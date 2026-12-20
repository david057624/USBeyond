import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from usbeyond.downgrade import downgrade_preflight, get_signing_status


class DowngradePreflightTests(unittest.TestCase):
    @patch("usbeyond.downgrade.get_signing_status", return_value={"status": "unsigned", "build": "21D61", "detail": "test"})
    @patch("usbeyond.downgrade.inspect_ipsw")
    def test_reports_unsigned_target_as_blocked(self, inspect, signing):
        inspect.return_value = {
            "file": "target.ipsw",
            "product_version": "17.3.1",
            "build_version": "21D61",
            "supported_identity_count": 1,
            "identities": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "target.ipsw"
            path.touch()
            result = downgrade_preflight(path)
        self.assertEqual(result["result"], "BLOCKED — research/preflight only")
        self.assertIn("iOS 17.3.1 is reported unsigned; a normal restore cannot install it.", result["blockers"])
        self.assertFalse(result["checks"]["shsh2_file_selected"])
        self.assertTrue(result["checks"]["signing_lookup_build_matches_target"])

    @patch("usbeyond.downgrade.get_signing_status", return_value={"status": "unavailable", "detail": "offline"})
    @patch("usbeyond.downgrade.inspect_ipsw")
    def test_wrong_build_is_flagged(self, inspect, signing):
        inspect.return_value = {
            "file": "wrong.ipsw",
            "product_version": "17.4",
            "build_version": "21E219",
            "supported_identity_count": 1,
            "identities": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wrong.ipsw"
            path.touch()
            result = downgrade_preflight(path)
        self.assertFalse(result["checks"]["target_version_matches_17_3_1_21D61"])
        self.assertIn("The selected IPSW is not iOS 17.3.1 build 21D61.", result["blockers"])

    @patch("usbeyond.downgrade.urlopen")
    def test_signing_lookup_rejects_same_version_wrong_build(self, urlopen):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b'{"firmwares":[{"version":"17.3.1","buildid":"21D50","signed":true}]}'

        urlopen.return_value = Response()
        result = get_signing_status(version="17.3.1", build="21D61")
        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["build"])
        self.assertEqual(result["observed_builds"], ["21D50"])
        self.assertIn("exact build 21D61", result["detail"])

    @patch("usbeyond.downgrade.urlopen")
    def test_signing_lookup_accepts_exact_build(self, urlopen):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b'{"firmwares":[{"version":"17.3.1","buildid":"21D61","signed":false}]}'

        urlopen.return_value = Response()
        result = get_signing_status(version="17.3.1", build="21D61")
        self.assertEqual(result["status"], "unsigned")
        self.assertEqual(result["build"], "21D61")


if __name__ == "__main__":
    unittest.main()
