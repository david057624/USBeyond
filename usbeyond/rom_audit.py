"""Offline A15 SecureROM image and claim-consistency auditor.

This module never communicates with a device or executes candidate payloads.
It validates ROM image metadata, maps published virtual addresses to file
offsets, parses optional Ghidra CSV listings, and checks arithmetic claims
against the buffer/transfer limits stated in public research.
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
A15_DFU_BUFFER_BASE = 0x1FC022000
A15_DFU_BUFFER_SIZE = 0x800
A15_MAX_DNLOAD = 0x800
A15_DA0_FIELD = 0x1FC022DA0

A15_ANCHORS = {
    "dfu_control_request_handler": 0x10001412C,
    "dfu_download_data_callback": 0x1000142E4,
    "dfu_endpoint_setup": 0x100014054,
    "dfu_event_loop_tick": 0x10000C4B4,
    "dfu_reinit": 0x10000C440,
    "sram_range_validator": 0x10000AB5C,
    "rsa_pkcs1_verify": 0x100024730,
    "img4_validate_manifest": 0x100006324,
    "security_mode_decision": 0x10001A68C,
}


def _parse_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    return int(str(value).strip(), 0)


def audit_published_buffer_claims(
    buffer_base: int = A15_DFU_BUFFER_BASE,
    buffer_size: int = A15_DFU_BUFFER_SIZE,
    max_dnload: int = A15_MAX_DNLOAD,
    da0_field: int = A15_DA0_FIELD,
    pointer_size: int = 8,
) -> dict:
    """Check whether the stated maximum single copy can reach the da0 field."""
    transfer_limit = min(buffer_size, max_dnload)
    field_offset = da0_field - buffer_base
    required_copy_length = field_offset + pointer_size
    gap = max(0, field_offset - transfer_limit)
    reachable = required_copy_length <= transfer_limit
    return {
        "buffer_base": hex(buffer_base),
        "buffer_size": hex(buffer_size),
        "max_dnload": hex(max_dnload),
        "da0_field_address": hex(da0_field),
        "da0_field_offset_from_buffer": hex(field_offset),
        "max_copy_end_exclusive": hex(buffer_base + transfer_limit),
        "bytes_needed_to_overwrite_da0_pointer": hex(required_copy_length),
        "unreachable_gap_before_da0_field": hex(gap),
        "single_copy_can_reach_da0_field": reachable,
        "status": "CONSISTENT" if reachable else "CONTRADICTED_BY_STATED_BOUNDS",
        "explanation": (
            "The stated transfer limit reaches the da0 field."
            if reachable else
            "A copy starting at the stated buffer base and limited to the stated "
            "0x800-byte DNLOAD/buffer size ends before the da0 field. Resetting "
            "bytes_received to zero changes the starting offset, not the maximum "
            "copy length. The published single-copy overwrite therefore does not "
            "follow from the stated bounds."
        ),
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
        # Ghidra may prefix addresses with a memory-space name, e.g. ram:10001412c.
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
    anchors: dict[str, dict] = {}

    listing: dict[int, dict[str, str]] = {}
    if listing_csv:
        listing = parse_ghidra_listing_csv(Path(listing_csv).read_text(encoding="utf-8-sig"))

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
        if listing:
            entry["ghidra_instruction"] = listing.get(address)
            entry["present_in_listing"] = address in listing
        anchors[name] = entry

    return {
        "tool": "USBeyond A15 SecureROM offline auditor",
        "device_target": "iPhone14,4 / D16AP / A15 T8110",
        "rom_path": str(path),
        "rom_size": actual_size,
        "expected_rom_size": expected_size,
        "rom_size_matches_expected": actual_size == expected_size,
        "load_base": hex(base),
        "sha256": digest,
        "device_contacted": False,
        "candidate_code_executed": False,
        "buffer_claim_arithmetic": audit_published_buffer_claims(),
        "anchors": anchors,
        "ghidra_listing_loaded": bool(listing_csv),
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
    parser.add_argument("--expected-size", default=hex(A15_ROM_SIZE), help="expected image size")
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
