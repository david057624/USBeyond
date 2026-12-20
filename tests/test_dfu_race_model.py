import unittest

from usbeyond.dfu_race_model import simulate_dfu_copy


class DfuRaceModelTests(unittest.TestCase):
    def test_getstatus_interleave_can_move_copy_below_checked_range(self):
        result = simulate_dfu_copy(
            destination_base=0x0FF0,
            bytes_received=0x10,
            transfer_limit=0x800,
            chunk_length=0x20,
            allowed_start=0x1000,
            allowed_end_exclusive=0x2000,
            dfu_state=7,
            interleave_getstatus=True,
        )
        self.assertTrue(result.range_check_passed)
        self.assertTrue(result.getstatus_reset_occurred)
        self.assertTrue(result.check_use_mismatch)
        self.assertEqual(result.validated_destination, 0x1000)
        self.assertEqual(result.copy_destination, 0x0FF0)
        self.assertFalse(result.copy_stays_inside_allowed_range)
        self.assertEqual(result.assessment, "CHECK_USE_MISMATCH_ESCAPES_ALLOWED_RANGE")

    def test_observed_a15_destination_stays_inside_staging_range(self):
        result = simulate_dfu_copy(
            destination_base=0x1FC050000,
            bytes_received=0x10,
            transfer_limit=0x370000,
            chunk_length=0x20,
            allowed_start=0x1FC050000,
            allowed_end_exclusive=0x1FC3C0000,
            dfu_state=7,
            interleave_getstatus=True,
        )
        self.assertTrue(result.range_check_passed)
        self.assertTrue(result.getstatus_reset_occurred)
        self.assertTrue(result.check_use_mismatch)
        self.assertEqual(result.copy_destination, 0x1FC050000)
        self.assertTrue(result.copy_stays_inside_allowed_range)
        self.assertEqual(result.assessment, "CHECK_USE_MISMATCH_WITHIN_ALLOWED_RANGE")

    def test_without_interleave_copy_uses_validated_destination(self):
        result = simulate_dfu_copy(
            destination_base=0x0FF0,
            bytes_received=0x10,
            transfer_limit=0x800,
            chunk_length=0x20,
            allowed_start=0x1000,
            allowed_end_exclusive=0x2000,
        )
        self.assertTrue(result.range_check_passed)
        self.assertFalse(result.check_use_mismatch)
        self.assertEqual(result.copy_destination, result.validated_destination)

    def test_getstatus_preconditions_are_required(self):
        result = simulate_dfu_copy(
            destination_base=0x1000,
            bytes_received=0x10,
            transfer_limit=0x800,
            chunk_length=0x20,
            allowed_start=0x1000,
            allowed_end_exclusive=0x2000,
            dfu_state=6,
            interleave_getstatus=True,
        )
        self.assertFalse(result.getstatus_reset_occurred)
        self.assertFalse(result.check_use_mismatch)

    def test_transfer_limit_is_still_enforced(self):
        result = simulate_dfu_copy(
            destination_base=0x1000,
            bytes_received=0x7F0,
            transfer_limit=0x800,
            chunk_length=0x20,
            allowed_start=0x1000,
            allowed_end_exclusive=0x2000,
            interleave_getstatus=True,
        )
        self.assertFalse(result.transfer_length_accepted)
        self.assertEqual(result.assessment, "REJECTED_BY_TRANSFER_LIMIT")


if __name__ == "__main__":
    unittest.main()
