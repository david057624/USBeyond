import unittest

from usbeyond.scanner import filtered_devices


class ScannerTests(unittest.TestCase):
    def test_filters_likely_apple_devices(self):
        report = {
            "devices": [
                {"name": "Apple Mobile Device USB Driver", "vendor_id": "05AC", "likely_apple_related": True},
                {"name": "Generic USB Camera", "vendor_id": "1234", "likely_apple_related": False},
                {"name": "DFU Device", "vendor_id": None, "likely_apple_related": True},
            ]
        }
        result = filtered_devices(report)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["vendor_id"], "05AC")
        self.assertEqual(result[1]["name"], "DFU Device")

    def test_include_all_returns_all_devices(self):
        devices = [{"name": "Camera"}, {"name": "Keyboard"}]
        self.assertEqual(filtered_devices({"devices": devices}, include_all=True), devices)


if __name__ == "__main__":
    unittest.main()
