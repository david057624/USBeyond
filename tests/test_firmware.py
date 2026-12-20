import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path

from usbeyond.firmware import inspect_ipsw


class FirmwareTests(unittest.TestCase):
    def _make_ipsw(self, manifest):
        tmp = tempfile.TemporaryDirectory()
        path = Path(tmp.name) / "test.ipsw"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
        self.addCleanup(tmp.cleanup)
        return path

    def test_matching_build_identity(self):
        manifest = {
            "ProductVersion": "17.3.1",
            "ProductBuildVersion": "21D61",
            "BuildIdentities": [{
                "Info": {"ProductType": "iPhone14,4", "Variant": "Customer Erase Install"},
                "ApBoardID": 16,
                "ApChipID": 33040,
                "ApSecurityDomain": 1,
            }],
        }
        result = inspect_ipsw(self._make_ipsw(manifest))
        self.assertEqual(result["product_version"], "17.3.1")
        self.assertEqual(result["build_version"], "21D61")
        self.assertEqual(result["supported_identity_count"], 1)
        self.assertEqual(result["identities"][0]["product_type"], "iPhone14,4")
        self.assertIn("NOT CHECKED", result["signing_status"])

    def test_rejects_identity_with_missing_product_type(self):
        manifest = {
            "BuildIdentities": [
                {"Info": {"Variant": "Customer Erase Install"}, "ApBoardID": 16},
            ],
        }
        result = inspect_ipsw(self._make_ipsw(manifest))
        self.assertEqual(result["supported_identity_count"], 0)
        self.assertEqual(result["identities"], [])

    def test_ignores_identity_for_another_product(self):
        manifest = {
            "BuildIdentities": [
                {"Info": {"ProductType": "iPhone14,5"}, "ApBoardID": 16},
            ],
        }
        result = inspect_ipsw(self._make_ipsw(manifest))
        self.assertEqual(result["supported_identity_count"], 0)

    def test_rejects_non_ipsw(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "not.ipsw"
            path.write_text("no")
            with self.assertRaises(ValueError):
                inspect_ipsw(path)


if __name__ == "__main__":
    unittest.main()
