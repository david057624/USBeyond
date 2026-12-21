import unittest

from usbeyond.dfu_info import parse_irecovery_query


class DfuInfoTests(unittest.TestCase):
    def test_parses_safe_identity_fields(self):
        output = """MODE: DFU
PRODUCT: iPhone14,4
CPID: 0x8110
CPRV: 0x11
CPFM: 0x03
SCEP: 0x01
BDID: 0x16
IBFL: 0x3C
ECID: 0x123456789ABCDEF0
SRNM: [redacted-device-serial]
"""
        fields = parse_irecovery_query(output)
        self.assertEqual(fields["MODE"], "DFU")
        self.assertEqual(fields["PRODUCT"], "iPhone14,4")
        self.assertEqual(fields["CPID"], "0x8110")
        self.assertEqual(fields["CPFM"], "0x03")
        self.assertNotIn("ECID", fields)
        self.assertNotIn("SRNM", fields)

    def test_ignores_unknown_fields(self):
        fields = parse_irecovery_query("UNKNOWN: value\nCPFM: 0x03\n")
        self.assertEqual(fields, {"CPFM": "0x03"})


if __name__ == "__main__":
    unittest.main()
