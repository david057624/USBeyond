"""Offline model of the T8110 DFU range-check/copy interleaving.

This models a candidate race from the T8110 SecureROM disassembly. It does
not communicate with USB hardware and does not prove that the interleaving
is schedulable on a physical device.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class DfuCopyModelResult:
    transfer_length_accepted: bool
    range_check_passed: bool
    validated_destination: int
    validated_end_exclusive: int
    copy_destination: int
    copy_end_exclusive: int
    copy_stays_inside_allowed_range: bool
    check_use_mismatch: bool
    getstatus_reset_occurred: bool
    getstatus_zeroed_region: tuple[int, int] | None
    bytes_received_after_interleave: int
    assessment: str

    def to_dict(self) -> dict:
        result = asdict(self)
        for key in ("validated_destination", "validated_end_exclusive",
                    "copy_destination", "copy_end_exclusive"):
            result[key] = hex(result[key])
        if self.getstatus_zeroed_region is not None:
            result["getstatus_zeroed_region"] = [
                hex(self.getstatus_zeroed_region[0]),
                hex(self.getstatus_zeroed_region[1]),
            ]
        return result


def simulate_dfu_copy(
    *,
    destination_base: int,
    bytes_received: int,
    transfer_limit: int,
    chunk_length: int,
    allowed_start: int,
    allowed_end_exclusive: int,
    dfu_state: int = 7,
    interleave_getstatus: bool = False,
) -> DfuCopyModelResult:
    """Model the range-check followed by a later reload for memcpy.

    The optional GETSTATUS interleave mirrors the observed state-7 path that
    clears the previous 16-byte tail and resets bytes_received when the
    counter is greater than 15. It is a hypothetical schedule, not a device
    exploit or proof that USB interrupt re-entry is possible.
    """
    values = (destination_base, bytes_received, transfer_limit, chunk_length,
              allowed_start, allowed_end_exclusive, dfu_state)
    if any(value < 0 for value in values):
        raise ValueError("model inputs must be non-negative")
    if allowed_end_exclusive < allowed_start:
        raise ValueError("allowed_end_exclusive must be >= allowed_start")

    transfer_accepted = bytes_received + chunk_length <= transfer_limit
    validated_destination = destination_base + bytes_received
    validated_end = validated_destination + chunk_length
    range_passed = (
        transfer_accepted
        and validated_destination >= allowed_start
        and validated_end <= allowed_end_exclusive
        and validated_end >= validated_destination
    )

    offset_after = bytes_received
    reset_occurred = False
    zeroed_region = None
    if interleave_getstatus and dfu_state == 7 and bytes_received > 0xF:
        zeroed_region = (
            destination_base + bytes_received - 0x10,
            destination_base + bytes_received,
        )
        offset_after = 0
        reset_occurred = True

    copy_destination = destination_base + offset_after
    copy_end = copy_destination + chunk_length
    copy_inside = (
        copy_destination >= allowed_start
        and copy_end <= allowed_end_exclusive
        and copy_end >= copy_destination
    )
    mismatch = copy_destination != validated_destination
    if not transfer_accepted:
        assessment = "REJECTED_BY_TRANSFER_LIMIT"
    elif not range_passed:
        assessment = "REJECTED_BY_RANGE_CHECK"
    elif mismatch and not copy_inside:
        assessment = "CHECK_USE_MISMATCH_ESCAPES_ALLOWED_RANGE"
    elif mismatch:
        assessment = "CHECK_USE_MISMATCH_WITHIN_ALLOWED_RANGE"
    else:
        assessment = "NO_MISMATCH_IN_THIS_SCHEDULE"

    return DfuCopyModelResult(
        transfer_length_accepted=transfer_accepted,
        range_check_passed=range_passed,
        validated_destination=validated_destination,
        validated_end_exclusive=validated_end,
        copy_destination=copy_destination,
        copy_end_exclusive=copy_end,
        copy_stays_inside_allowed_range=copy_inside,
        check_use_mismatch=mismatch,
        getstatus_reset_occurred=reset_occurred,
        getstatus_zeroed_region=zeroed_region,
        bytes_received_after_interleave=offset_after,
        assessment=assessment,
    )
