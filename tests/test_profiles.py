import unittest

from usbeyond.profiles import get_profile


class ProfileTests(unittest.TestCase):
    def test_iphone_13_mini_profile(self):
        profile = get_profile()
        self.assertEqual(profile["product_type"], "iPhone14,4")
        self.assertEqual(profile["soc_identifier"], "T8110")
        self.assertEqual(profile["cpid"], "0x8110")
        self.assertEqual(profile["board_config"], "D16AP")

    def test_unknown_profile(self):
        with self.assertRaises(ValueError):
            get_profile("not-a-chip")


if __name__ == "__main__":
    unittest.main()
