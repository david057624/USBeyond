import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from usbeyond.firmware import inspect_ipsw

class FirmwareTests(unittest.TestCase):
    def test_matching_build_identity(self):
        manifest = {"ProductVersion": "17.3.1", "ProductBuildVersion": "21D61",
                    "BuildIdentities": [{"Info": {"ProductType": "iPhone14,4", "Variant": "Customer Erase Install"},
                                         "ApBoardID": 16, "ApChipID": 33040, "ApSecurityDomain": 1}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.ipsw"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
            result = inspect_ipsw(path)
        self.assertEqual(result["product_version"], "17.3.1")
        self.assertEqual(result["build_version"], "21D61")
        self.assertEqual(result["supported_identity_count"], 1)
        self.assertIn("NOT CHECKED", result["signing_status"])

    def test_rejects_non_ipsw(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "not.ipsw"
            path.write_text("no")
            with self.assertRaises(ValueError):
                inspect_ipsw(path)

if __name__ == "__main__":
    unittest.main()
