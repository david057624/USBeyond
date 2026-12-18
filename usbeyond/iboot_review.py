"""Offline, non-executing review of the public A14-A16 iBoot DFU PoC."""
from __future__ import annotations

import re
from pathlib import Path


def review_iboot_poc(source: str, device_ios: str | None = None) -> dict:
    """Inspect source text only. Never compiles, imports, or executes the candidate."""
    constants = {
        name: value
        for name, value in re.findall(
            r"^\s*#define\s+(IBOOT_[A-Z0-9_]+)\s+(0x[0-9a-fA-F]+ULL)",
            source,
            flags=re.MULTILINE,
        )
    }
    has_dnload = bool(re.search(r"DFU_DNLOAD\s+1", source)) and "DFU_DNLOAD" in source
    has_abort_race = "DFU_ABORT" in source and "pthread_create" in source
    writes_fixed_addresses = "emitwrite32" in source and "emitwrite64" in source
    disconnect_is_success = bool(re.search(r"rc2\s*<\s*0", source)) and "won = 1" in source
    serial_marker_check = '"PWND"' in source or "'PWND'" in source

    version_match = re.search(
        r"Affected versions:\s*iOS\s*([0-9.]+)\s*-\s*([0-9.]+)",
        source,
        flags=re.IGNORECASE,
    )
    version_range = list(version_match.groups()) if version_match else None
    device_version_in_claimed_range = None
    if device_ios and version_range:
        def parts(v: str) -> tuple[int, ...]:
            return tuple(int(x) for x in v.split("."))
        current = parts(device_ios)
        device_version_in_claimed_range = parts(version_range[0]) <= current <= parts(version_range[1])

    findings = []
    if has_dnload:
        findings.append("Candidate sends DFU_DNLOAD data to the device; this is an active device-state-changing operation.")
    if has_abort_race:
        findings.append("Candidate races DFU_ABORT against other DFU requests using a worker thread.")
    if writes_fixed_addresses:
        findings.append("Generated payload contains fixed-address memory writes; address validity is firmware/build dependent.")
    if disconnect_is_success:
        findings.append("A failed GETSTATUS transfer is treated as a race win; USB disconnection alone does not prove code execution.")
    if serial_marker_check:
        findings.append("The only explicit success marker is a USB serial string containing PWND; this needs independent validation.")

    return {
        "tool": "USBeyond offline iBoot PoC reviewer",
        "source_executed": False,
        "device_contacted": False,
        "version_claim": version_range,
        "device_ios": device_ios,
        "device_version_in_claimed_range": device_version_in_claimed_range,
        "hardcoded_iboot_addresses": constants,
        "behaviour": {
            "sends_dfu_dnload": has_dnload,
            "races_dfu_abort": has_abort_race,
            "generates_fixed_address_writes": writes_fixed_addresses,
            "treats_usb_error_as_race_win": disconnect_is_success,
            "checks_pwnd_serial_marker": serial_marker_check,
        },
        "findings": findings,
        "assessment": (
            "UNVERIFIED RESEARCH PoC. Source-level claims are not proof of A15 code execution "
            "or downgrade capability. Do not run against a device until independently validated."
        ),
    }


def review_iboot_poc_file(path: str | Path, device_ios: str | None = None) -> dict:
    candidate = Path(path)
    return review_iboot_poc(candidate.read_text(encoding="utf-8", errors="replace"), device_ios)
