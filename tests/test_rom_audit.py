import tempfile
import unittest
from pathlib import Path

from usbeyond.rom_audit import (
    A15_DA0_FIELD,
    A15_DFU_CONTROL_BASE,
    A15_DFU_ENDPOINT_INIT_FLAG,
    A15_DFU_POOL_POINTER,
    A15_DFU_REINIT_FLAG,
    A15_ENDPOINT_BUFFER_PTR_FIELD,
    audit_published_buffer_claims,
    audit_rom_image,
    decode_relative_jump_table,
    find_aarch64_bl_xrefs,
    find_aarch64_unsigned_immediate_refs,
    parse_ghidra_listing_csv,
)


class RomAuditTests(unittest.TestCase):
    def test_control_block_is_not_the_allocated_endpoint_buffer(self):
        result = audit_published_buffer_claims()
        self.assertEqual(result["static_control_block_base"], hex(A15_DFU_CONTROL_BASE))
        self.assertEqual(result["control_block_fields"]["reinit_flag_0x570"], hex(A15_DFU_REINIT_FLAG))
        self.assertEqual(result["control_block_fields"]["pool_pointer_0x580"], hex(A15_DFU_POOL_POINTER))
        self.assertEqual(result["control_block_fields"]["endpoint_init_flag_0xD81"], hex(A15_DFU_ENDPOINT_INIT_FLAG))
        self.assertEqual(result["da0_pointer_field_address"], hex(A15_DA0_FIELD))
        self.assertEqual(result["endpoint_buffer_pointer_field_address"], hex(A15_ENDPOINT_BUFFER_PTR_FIELD))
        self.assertFalse(result["control_block_base_is_the_allocated_buffer"])
        self.assertTrue(result["actual_endpoint_buffer_is_separately_allocated"])
        self.assertFalse(result["toctou_reset_alone_proves_out_of_bounds_copy"])
        self.assertTrue(result["event_loop_dispatch_uses_pointer_authentication"])
        self.assertIn("0x100013FF0", result["observed_direct_da0_references"]["writer"])
        self.assertEqual(len(result["observed_direct_da0_references"]["readers"]), 2)
        race = result["candidate_check_use_race"]
        self.assertTrue(race["validated_pointer_and_copied_pointer_are_reloaded_separately"])
        self.assertEqual(race["status"], "CANDIDATE_REQUIRES_CONCURRENCY_PROOF")
        self.assertEqual(result["range_bypass_flag"]["runtime_value_on_iPhone14_4"], "UNKNOWN")
        self.assertFalse(result["range_bypass_flag"]["direct_writer_identified_in_static_scan"])
        descriptor = result["usb_descriptor_claim_audit"]
        self.assertEqual(descriptor["set_descriptor_target"], "0x100013B74")
        self.assertFalse(descriptor["usb_burst_set_descriptor_overflow_supported_by_this_path"])
        self.assertEqual(result["status"], "PUBLISHED_LAYOUT_INTERPRETATION_CONTRADICTED")

    def test_parses_ghidra_csv_with_ram_prefix(self):
        listing = (
            "Address,Bytes,Mnemonic,Operands\n"
            '"ram:10001412c","fd 7b bf a9","STP","X29, X30, [SP,#-0x10]!"\n'
            '"ram:100014130","00 00 00 14","B","0x100014130"\n'
        )
        parsed = parse_ghidra_listing_csv(listing)
        self.assertIn(0x10001412C, parsed)
        self.assertEqual(parsed[0x10001412C]["mnemonic"], "STP")

    def test_decodes_relative_jump_table(self):
        table_address = 0x100000100
        entries = (0x20, -0x10)
        table = b"".join(value.to_bytes(4, "little", signed=True) for value in entries)
        data = bytes(0x100) + table
        targets = decode_relative_jump_table(data, table_address, 2, base=0x100000000)
        self.assertEqual(targets, [0x100000120, 0x1000000F0])

    def test_finds_direct_aarch64_bl_caller(self):
        pc_offset = 0x100
        displacement = 0x100
        instruction = 0x94000000 | (displacement // 4)
        data = bytes(pc_offset) + instruction.to_bytes(4, "little") + bytes(0x100)
        callers = find_aarch64_bl_xrefs(data, 0x100000200, base=0x100000000)
        self.assertEqual(callers, [0x100000100])

    def test_finds_ldr_x_using_da0_immediate_offset(self):
        imm12 = 0xDA0 // 8
        instruction = 0xF9400000 | (imm12 << 10) | (9 << 5) | 9
        references = find_aarch64_unsigned_immediate_refs(instruction.to_bytes(4, "little"), 0xDA0)
        self.assertEqual(len(references), 1)
        self.assertEqual(references[0]["operation"], "LDR X")
        self.assertEqual(references[0]["base_register"], 9)
        self.assertEqual(references[0]["target_register"], 9)

    def test_audits_raw_image_and_anchor_offsets(self):
        with tempfile.TemporaryDirectory() as directory:
            rom = Path(directory) / "rom.bin"
            rom.write_bytes(bytes(range(256)) * 4096)
            report = audit_rom_image(rom)
        self.assertEqual(report["rom_size"], 0x100000)
        self.assertTrue(report["rom_size_matches_expected"])
        self.assertFalse(report["device_contacted"])
        self.assertTrue(report["anchors"]["rsa_pkcs1_verify"]["inside_image"])
        self.assertTrue(report["anchors"]["dfu_teardown"]["inside_image"])
        self.assertEqual(report["static_reference_scan"]["memcpy_direct_bl_callers"], [])


if __name__ == "__main__":
    unittest.main()
