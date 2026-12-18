import unittest

from usbeyond.iboot_review import review_iboot_poc


SAMPLE = r"""
#define IBOOT_DFU_BUF 0x2006500ULL
#define IBOOT_PAYLOAD_EXEC 0x86bab9388ULL
#define DFU_DNLOAD 1
#define DFU_ABORT 6
pthread_create(&tid, NULL, aborter, &rs);
libusb_control_transfer(dev, 0x21, DFU_DNLOAD, 0, 0, dnbuf, 0x800, 2000);
if (rc2 < 0) { won = 1; }
int pwnd = strstr((char *)serial, "PWND") != NULL;
static size_t emitwrite64(void) { return 0; }
"""


class IbootReviewTests(unittest.TestCase):
    def test_flags_active_race_and_unverified_success_signal(self):
        result = review_iboot_poc(SAMPLE, "27.0")
        self.assertFalse(result["source_executed"])
        self.assertFalse(result["device_contacted"])
        self.assertTrue(result["behaviour"]["sends_dfu_dnload"])
        self.assertTrue(result["behaviour"]["races_dfu_abort"])
        self.assertTrue(result["behaviour"]["treats_usb_error_as_race_win"])
        self.assertTrue(result["behaviour"]["checks_pwnd_serial_marker"])
        self.assertIn("IBOOT_PAYLOAD_EXEC", result["hardcoded_iboot_addresses"])

    def test_detects_firmware_claim_mismatch(self):
        result = review_iboot_poc("Affected versions: iOS 26.0 - 26.6.0", "27.0")
        self.assertFalse(result["device_version_in_claimed_range"])

    def test_unknown_version_claim_is_not_guessed(self):
        result = review_iboot_poc("no version information")
        self.assertIsNone(result["version_claim"])
        self.assertIsNone(result["device_version_in_claimed_range"])


if __name__ == "__main__":
    unittest.main()
