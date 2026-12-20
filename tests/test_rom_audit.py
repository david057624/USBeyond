import tempfile
import unittest
from pathlib import Path

from usbeyond.rom_audit import (
    A15_DA0_FIELD,
    A15_DFU_BUFFER_BASE,
    audit_published_buffer_claims,
    audit_rom_image,
    parse_ghidra_listing_csv,
)


class RomAuditTests(unittest.TestCase):
    def test_published_single_copy_cannot_reach_da0_pointer(self):
        result = audit_published_buffer_claims()
        self.assertFalse(result["single_copy_can_reach_da0_field"])
        self.assertEqual(result["da0_field_offset_from_buffer"], "0xda0")
        self.assertEqual(result["bytes_needed_to_overwrite_da0_pointer"], "0xda8")
        self.assertEqual(result["unreachable_gap_before_da0_field"], "0x5a0")
        self.assertEqual(result["status"], "CONTRADICTED_BY_STATED_BOUNDS")

    def test_custom_bounds_can_reach_field(self):
        result = audit_published_buffer_claims(
            buffer_base=A15_DFU_BUFFER_BASE,
            buffer_size=0x1000,
            max_dnload=0x1000,
            da0_field=A15_DA0_FIELD,
        )
        self.assertTrue(result["single_copy_can_reach_da0_field"])

    def test_parses_ghidra_csv_with_ram_prefix(self):
        listing = (
            "Address,Bytes,Mnemonic,Operands\n"
            "ram:10001412c,fd 7b bf a9,STP,X29, X30, [SP,#-0x10]!\n"
            "100014130,00 00 00 14,B,0x100014130\n"
        )
        parsed = parse_ghidra_listing_csv(listing)
        self.assertIn(0x10001412C, parsed)
        self.assertEqual(parsed[0x10001412C]["mnemonic"], "STP")

    def test_audits_raw_image_and_anchor_offsets(self):
        with tempfile.TemporaryDirectory() as directory:
            rom = Path(directory) / "rom.bin"
            rom.write_bytes(bytes(range(256)) * 4096)
            report = audit_rom_image(rom)
        self.assertEqual(report["rom_size"], 0x100000)
        self.assertTrue(report["rom_size_matches_expected"])
        self.assertFalse(report["device_contacted"])
        self.assertTrue(report["anchors"]["rsa_pkcs1_verify"]["inside_image"])


if __name__ == "__main__":
    unittest.main()
