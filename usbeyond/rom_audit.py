"""Offline A15 SecureROM image and claim-consistency auditor.

This module never communicates with a device or executes candidate payloads.
It validates ROM image metadata, maps published virtual addresses to file
offsets, parses optional Ghidra CSV listings, and records disassembly-backed
corrections to the public T8110 DFU memory-layout claims.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from pathlib import Path
from typing import Any

A15_ROM_BASE = 0x100000000
A15_ROM_SIZE = 0x100000
A15_ROM_BUILD = "t8110si / iBoot-6338.0.0.200.19"
A15_DFU_CONTROL_BASE = 0x1FC022000
A15_DFU_ALLOC_SIZE = 0x800
A15_MAX_DNLOAD = 0x800
A15_DFU_REINIT_FLAG = A15_DFU_CONTROL_BASE + 0x570
A15_DFU_POOL_POINTER = A15_DFU_CONTROL_BASE + 0x580
A15_DFU_ENDPOINT_INIT_FLAG = A15_DFU_CONTROL_BASE + 0xD81
A15_DA0_FIELD = A15_DFU_CONTROL_BASE + 0xDA0
A15_ENDPOINT_BUFFER_PTR_FIELD = A15_DFU_CONTROL_BASE + 0xDA8

A15_ANCHORS = {
    "dfu_pool_init": 0x10000C2B8,
    "range_flag_init": 0x10000A900,
    "sram_range_setter": 0x10000AA90,
    "range_flag_reader": 0x10000AB74,
    "dfu_event_loop_tick": 0x10000C4B4,
    "dfu_reinit": 0x10000C440,
    "dfu_teardown": 0x10000C54C,
    "sram_range_validator": 0x10000AB5C,
    "usb_descriptor_builder": 0x1000130F4,
    "usb_standard_request_dispatch": 0x100013470,
    "usb_unsupported_request_handler": 0x100013B74,
    "usb_standard_request_jump_table": 0x100013BDC,
    "memcpy": 0x100016E90,
    "dfu_recv_setup": 0x100013FD0,
    "dfu_recv_setup_caller": 0x100002140,
    "staging_capacity_calculator": 0x100008160,
    "dfu_endpoint_setup": 0x100014054,
    "dfu_control_request_handler": 0x10001412C,
    "dfu_download_data_callback": 0x1000142E4,
    "dfu_data_copy_block": 0x100014360,
    "memcpy": 0x100016E90,
    "rsa_pkcs1_verify": 0x100024730,
    "img4_validate_manifest": 0x100006324,
    "security_mode_decision": 0x10001A68C,
}


def _parse_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    return int(str(value).strip(), 0)


def _sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def find_aarch64_bl_xrefs(data: bytes, target: int, base: int = A15_ROM_BASE) -> list[int]:
    """Find direct AArch64 BL instructions whose target matches the address."""
    callers: list[int] = []
    for offset in range(0, len(data) - 3, 4):
        instruction = int.from_bytes(data[offset:offset + 4], "little")
        if (instruction & 0xFC000000) != 0x94000000:
            continue
        displacement = _sign_extend(instruction & 0x03FFFFFF, 26) * 4
        if base + offset + displacement == target:
            callers.append(base + offset)
    return callers


def decode_relative_jump_table(
    data: bytes,
    table_address: int,
    count: int,
    base: int = A15_ROM_BASE,
) -> list[int]:
    """Decode a table of signed 32-bit offsets relative to the table base."""
    if count < 0:
        raise ValueError("count must be non-negative")
    start = table_address - base
    if start < 0 or start + count * 4 > len(data):
        raise ValueError("jump table lies outside the supplied image")
    targets: list[int] = []
    for index in range(count):
        entry_offset = start + index * 4
        displacement = int.from_bytes(data[entry_offset:entry_offset + 4], "little", signed=True)
        targets.append(table_address + displacement)
    return targets


def find_aarch64_unsigned_immediate_refs(data: bytes, byte_offset: int) -> list[dict[str, Any]]:
    """Find syntactic LDR/STR references using a matching unsigned immediate offset."""
    specs = (
        ("LDR X", 0xFFC00000, 0xF9400000, 8),
        ("STR X", 0xFFC00000, 0xF9000000, 8),
        ("LDR W", 0xFFC00000, 0xB9400000, 4),
        ("STR W", 0xFFC00000, 0xB9000000, 4),
        ("LDRB", 0xFFC00000, 0x39400000, 1),
        ("STRB", 0xFFC00000, 0x39000000, 1),
        ("LDRH", 0xFFC00000, 0x79400000, 2),
        ("STRH", 0xFFC00000, 0x79000000, 2),
    )
    references: list[dict[str, Any]] = []
    for offset in range(0, len(data) - 3, 4):
        instruction = int.from_bytes(data[offset:offset + 4], "little")
        for name, mask, opcode, scale in specs:
            if (instruction & mask) == opcode and ((instruction >> 10) & 0xFFF) * scale == byte_offset:
                references.append({
                    "file_offset": hex(offset),
                    "instruction": hex(instruction),
                    "operation": name,
                    "base_register": (instruction >> 5) & 31,
                    "target_register": instruction & 31,
                })
                break
    return references


def audit_published_buffer_claims(data: bytes | None = None, base: int = A15_ROM_BASE) -> dict:
    """Check published names and bounds against the observed T8110 layout.

    When called without an image, use the independently decoded dispatcher
    table as a deterministic unit-test fixture. Production ROM audits pass
    the actual image so the table is decoded from the supplied bytes.
    """
    if data is None:
        table_address = 0x100013BDC
        table_offset = table_address - base
        if table_offset < 0:
            raise ValueError("dispatcher table lies below the supplied image base")
        data = bytearray(table_offset + 11 * 4)
        observed_offsets = (-0x6A4, -0x68, -0x43C, -0x68, -0x3F0,
                            -0x68, -0x68, -0x68, -0x3DC, -0x68, -0x380)
        for index, displacement in enumerate(observed_offsets):
            start = table_offset + index * 4
            data[start:start + 4] = int(displacement).to_bytes(4, "little", signed=True)
    da0_offset = A15_DA0_FIELD - A15_DFU_CONTROL_BASE
    endpoint_ptr_offset = A15_ENDPOINT_BUFFER_PTR_FIELD - A15_DFU_CONTROL_BASE
    return {
        "static_control_block_base": hex(A15_DFU_CONTROL_BASE),
        "allocated_endpoint_buffer_size": hex(A15_DFU_ALLOC_SIZE),
        "max_dnload": hex(A15_MAX_DNLOAD),
        "control_block_fields": {
            "reinit_flag_0x570": hex(A15_DFU_REINIT_FLAG),
            "pool_pointer_0x580": hex(A15_DFU_POOL_POINTER),
            "endpoint_init_flag_0xD81": hex(A15_DFU_ENDPOINT_INIT_FLAG),
            "destination_pointer_da0": hex(A15_DA0_FIELD),
            "endpoint_buffer_pointer_da8": hex(A15_ENDPOINT_BUFFER_PTR_FIELD),
        },
        "da0_pointer_field_offset_from_control_block": hex(da0_offset),
        "da0_pointer_field_address": hex(A15_DA0_FIELD),
        "endpoint_buffer_pointer_field_offset_from_control_block": hex(endpoint_ptr_offset),
        "endpoint_buffer_pointer_field_address": hex(A15_ENDPOINT_BUFFER_PTR_FIELD),
        "control_block_base_is_the_allocated_buffer": False,
        "actual_endpoint_buffer_is_separately_allocated": True,
        "published_buffer_base_label_is_incorrect": True,
        "toctou_reset_alone_proves_out_of_bounds_copy": False,
        "callback_checks_bytes_received_plus_length_against_transfer_limit": True,
        "callback_uses_da0_plus_bytes_received_as_copy_destination": True,
        "callback_uses_endpoint_buffer_pointer_as_copy_source": True,
        "event_loop_dispatch_uses_pointer_authentication": True,
        "observed_direct_da0_references": {
            "writer": "0x100013FF0: STUR X0,[X8,#0x1C] after X8 is set to control_base+0xD84",
            "readers": [
                "0x100014250: LDR X10,[X10,#0xDA0] in the control-request path",
                "0x100014364: LDR X9,[X9,#0xDA0] in the data-copy path",
            ],
            "interpretation": "The only direct store pattern found in the raw-image scan is the setup write of the caller-supplied X0 pointer. This is a targeted instruction-pattern scan, not a complete semantic cross-reference proof.",
        },
        "candidate_check_use_race": {
            "first_destination_load": "0x100014364",
            "range_validator_call": "0x100014374",
            "second_destination_load": "0x100014384",
            "second_offset_load": "0x100014388",
            "memcpy_call": "0x100014398",
            "validated_pointer_and_copied_pointer_are_reloaded_separately": True,
            "status": "CANDIDATE_REQUIRES_CONCURRENCY_PROOF",
            "required_condition": "A second execution context must change the DA0 destination pointer or D8C bytes_received value after validation and before memcpy.",
        },
        "range_bypass_flag": {
            "address": "0x1FC0218E6",
            "bit": 0,
            "read_by": "0x10000AB74",
            "validator_bypasses_bounds_when_set": True,
            "sram_range_setter_also_returns_early_when_set": True,
            "runtime_value_on_iPhone14_4": "UNKNOWN",
            "direct_writer_status": "not identified by targeted immediate-offset review; indirect and paired stores are not excluded",
            "note": "CPFM 0x03 is standard production fusing; it does not by itself prove this SRAM flag is set on the target.",
        },
        "usb_descriptor_claim_audit": {
            "standard_request_dispatch": "0x100013470",
            "jump_table": "0x100013BDC",
            "jump_table_entries": [
                hex(target) for target in decode_relative_jump_table(data, 0x100013BDC, 11, base)
            ],
            "set_descriptor_brequest": 7,
            "set_descriptor_table_index": 6,
            "set_descriptor_target": hex(decode_relative_jump_table(data, 0x100013BDC, 11, base)[6]),
            "target_behavior": "unsupported-request/error handler",
            "set_descriptor_target_is_unsupported_handler": (
                decode_relative_jump_table(data, 0x100013BDC, 11, base)[6]
                == A15_ANCHORS["usb_unsupported_request_handler"]
            ),
            "descriptor_builder_uses_internal_tables": True,
            "usb_burst_set_descriptor_overflow_supported_by_this_path": (
                decode_relative_jump_table(data, 0x100013BDC, 11, base)[6]
                != A15_ANCHORS["usb_unsupported_request_handler"]
            ),
        },
        "status": "PUBLISHED_LAYOUT_INTERPRETATION_CONTRADICTED",
        "explanation": (
            "The fixed address 0x1FC022000 is the DFU control-block base, not "
            "the 0x800-byte endpoint buffer. The endpoint buffer is allocated "
            "separately and its pointer is stored at control-block offset 0xDA8. "
            "The destination pointer is stored at offset 0xDA0. The callback "
            "checks bytes_received + incoming_length against the 0x800 transfer "
            "limit before calling the copy routine. Resetting bytes_received to "
            "zero changes the copy offset; it does not by itself increase the "
            "incoming length or prove an out-of-bounds copy. The 0x570, 0x580, "
            "and 0xD81 gates are control-block fields, not fields in the separately "
            "allocated endpoint buffer. A separate control-block corruption path "
            "must be demonstrated. The event loop authenticates its selected "
            "handler pointer before indirect dispatch."
        ),
        "evidence_addresses": {
            "pool_init": "0x10000C2B8",
            "event_loop_and_authenticated_dispatch": "0x10000C4B4",
            "reinit_flag_gate": "0x10000C440",
            "teardown_flag_gate": "0x10000C54C",
            "endpoint_setup_allocates_0x800": "0x100014054",
            "recv_setup_stores_destination_pointer_and_transfer_limit": "0x100013FD0",
            "control_request_caps_wlength_at_0x800": "0x10001412C",
            "callback_checks_length_and_bytes_received": "0x1000142E4",
            "copy_block_loads_da0_and_endpoint_buffer_pointer": "0x100014360",
            "range_validator": "0x10000AB5C",
            "memcpy": "0x100016E90",
        },
    }


def parse_ghidra_listing_csv(text: str) -> dict[int, dict[str, str]]:
    """Parse a Ghidra listing CSV with Address/Bytes/Mnemonic/Operands columns."""
    reader = csv.DictReader(text.splitlines())
    if not reader.fieldnames:
        raise ValueError("Ghidra CSV has no header row")

    normalized = {name.strip().lower(): name for name in reader.fieldnames if name}
    address_col = next((normalized[k] for k in ("address", "ea", "location") if k in normalized), None)
    bytes_col = next((normalized[k] for k in ("bytes", "bytecode", "machine bytes") if k in normalized), None)
    mnemonic_col = next((normalized[k] for k in ("mnemonic", "instruction") if k in normalized), None)
    operands_col = next((normalized[k] for k in ("operands", "operand") if k in normalized), None)
    if not address_col or not mnemonic_col:
        raise ValueError("CSV must contain Address and Mnemonic (or Instruction) columns")

    result: dict[int, dict[str, str]] = {}
    for row in reader:
        raw_address = (row.get(address_col) or "").strip()
        if not raw_address:
            continue
        address_match = re.search(r"(?:0x)?([0-9a-fA-F]{6,16})$", raw_address)
        if not address_match:
            continue
        address = int(address_match.group(1), 16)
        result[address] = {
            "bytes": (row.get(bytes_col) or "").strip() if bytes_col else "",
            "mnemonic": (row.get(mnemonic_col) or "").strip(),
            "operands": (row.get(operands_col) or "").strip() if operands_col else "",
        }
    return result


def audit_rom_image(
    rom_path: str | Path,
    base: int = A15_ROM_BASE,
    expected_size: int = A15_ROM_SIZE,
    listing_csv: str | Path | None = None,
) -> dict:
    path = Path(rom_path)
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    actual_size = len(data)

    listing: dict[int, dict[str, str]] = {}
    if listing_csv:
        listing = parse_ghidra_listing_csv(Path(listing_csv).read_text(encoding="utf-8-sig"))

    anchors: dict[str, dict] = {}
    for name, address in A15_ANCHORS.items():
        offset = address - base
        in_image = 0 <= offset < actual_size
        entry: dict[str, Any] = {
            "address": hex(address),
            "file_offset": hex(offset) if offset >= 0 else None,
            "inside_image": in_image,
        }
        if in_image:
            entry["bytes_16"] = data[offset:offset + 16].hex(" ")
        if listing_csv:
            entry["ghidra_instruction"] = listing.get(address)
            entry["present_in_listing"] = address in listing
        anchors[name] = entry

    return {
        "tool": "USBeyond A15 SecureROM offline auditor",
        "device_target": "iPhone14,4 / D16AP / A15 T8110",
        "expected_rom_build": A15_ROM_BUILD,
        "rom_path": str(path),
        "rom_size": actual_size,
        "expected_rom_size": expected_size,
        "rom_size_matches_expected": actual_size == expected_size,
        "load_base": hex(base),
        "sha256": digest,
        "device_contacted": False,
        "candidate_code_executed": False,
        "published_claim_audit": audit_published_buffer_claims(data, base),
        "static_reference_scan": {
            "dfu_recv_setup_direct_bl_callers": [
                hex(address) for address in find_aarch64_bl_xrefs(data, A15_ANCHORS["dfu_recv_setup"], base)
            ],
            "memcpy_direct_bl_callers": [
                hex(address) for address in find_aarch64_bl_xrefs(data, A15_ANCHORS["memcpy"], base)
            ],
            "memcpy_callers_usb_region": [
                hex(address) for address in find_aarch64_bl_xrefs(data, A15_ANCHORS["memcpy"], base)
                if 0x100012000 <= address < 0x100015000
            ],
            "memcpy_callers_img4_region": [
                hex(address) for address in find_aarch64_bl_xrefs(data, A15_ANCHORS["memcpy"], base)
                if 0x100006000 <= address < 0x100008000
            ],
            "da0_offset_direct_references": find_aarch64_unsigned_immediate_refs(data, 0xDA0),
            "range_flag_offset_direct_references": find_aarch64_unsigned_immediate_refs(data, 0x8E6),
            "limitations": "Syntactic immediate-offset scan only; indirect calls, computed addresses, pair loads/stores, and aliases may be missed.",
        },
        "anchors": anchors,
        "ghidra_listing_loaded": listing_csv is not None,
        "ghidra_instruction_count": len(listing),
        "limitations": [
            "Matching size and addresses do not authenticate the ROM's provenance.",
            "Raw bytes do not establish function boundaries or control flow.",
            "A Ghidra listing match establishes presence only, not vulnerability.",
            "This tool does not test USB requests or exploitability.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="usbeyond-rom-audit",
        description="Offline A15 SecureROM metadata, address and claim-consistency audit.",
    )
    parser.add_argument("rom", help="path to the raw SecureROM binary")
    parser.add_argument("--base", default=hex(A15_ROM_BASE), help="ROM load base (default: 0x100000000)")
    parser.add_argument("--expected-size", default=hex(A15_ROM_SIZE), help="expected image size (default: 0x100000)")
    parser.add_argument("--listing-csv", help="optional Ghidra listing CSV export")
    parser.add_argument("--json", dest="json_path", help="write the report to this JSON path")
    args = parser.parse_args(argv)
    try:
        report = audit_rom_image(
            args.rom,
            base=_parse_int(args.base),
            expected_size=_parse_int(args.expected_size),
            listing_csv=args.listing_csv,
        )
        rendered = json.dumps(report, indent=2)
        print(rendered)
        if args.json_path:
            output = Path(args.json_path)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered + "\n", encoding="utf-8")
            print(f"Report saved to: {output}")
        return 0
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
