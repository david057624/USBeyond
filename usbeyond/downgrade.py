"""Read-only downgrade preflight for the initial iPhone 13 mini target."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

from .firmware import inspect_ipsw

PRODUCT_TYPE = "iPhone14,4"
TARGET_VERSION = "17.3.1"
TARGET_BUILD = "21D61"
SIGNING_URL = f"https://api.ipsw.me/v4/device/{PRODUCT_TYPE}?type=ipsw"


def get_signing_status(
    version: str = TARGET_VERSION,
    build: str = TARGET_BUILD,
    timeout: int = 8,
) -> dict:
    """Query ipsw.me for the exact version/build; this is not Apple TSS authorization."""
    request = Request(SIGNING_URL, headers={"User-Agent": "USBeyond/0.1"})
    try:
        with urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
        version_matches = [
            firmware for firmware in data.get("firmwares", [])
            if firmware.get("version") == version
        ]
        match = next(
            (firmware for firmware in version_matches if firmware.get("buildid") == build),
            None,
        )
        if match is None:
            observed_builds = sorted({
                str(firmware.get("buildid"))
                for firmware in version_matches
                if firmware.get("buildid")
            })
            return {
                "status": "unknown",
                "build": None,
                "observed_builds": observed_builds,
                "detail": (
                    f"Version {version} was listed, but the exact build {build} "
                    "was not found in the third-party index."
                    if version_matches
                    else "Target firmware version was not listed by the index."
                ),
            }
        return {
            "status": "signed" if match.get("signed") else "unsigned",
            "build": match.get("buildid"),
            "detail": "Third-party index result; Apple TSS must authorize every restore.",
        }
    except (OSError, URLError, ValueError, KeyError) as exc:
        return {"status": "unavailable", "detail": f"Signing lookup unavailable: {exc}"}


def downgrade_preflight(ipsw_path: str | Path, shsh_path: str | Path | None = None) -> dict:
    """Inspect inputs and report blockers. Never contacts Apple TSS or restores a device."""
    firmware = inspect_ipsw(ipsw_path, product_type=PRODUCT_TYPE)
    identity_ok = firmware["supported_identity_count"] > 0
    version_ok = (
        firmware["product_version"] == TARGET_VERSION
        and firmware["build_version"] == TARGET_BUILD
    )
    blob_present = bool(shsh_path and Path(shsh_path).is_file())
    signing = get_signing_status(version=TARGET_VERSION, build=TARGET_BUILD)
    checks = {
        "target_device_identity_matches": identity_ok,
        "target_version_matches_17_3_1_21D61": version_ok,
        "shsh2_file_selected": blob_present,
        "target_firmware_signing_status": signing["status"],
        "signing_lookup_build_matches_target": signing.get("build") == TARGET_BUILD,
    }
    blockers = []
    if not identity_ok:
        blockers.append("The IPSW has no BuildIdentity explicitly identifying iPhone14,4.")
    if not version_ok:
        blockers.append("The selected IPSW is not iOS 17.3.1 build 21D61.")
    if signing["status"] == "unsigned":
        blockers.append("iOS 17.3.1 is reported unsigned; a normal restore cannot install it.")
    elif signing["status"] != "signed":
        blockers.append("Signing status for the exact target build could not be confirmed; do not attempt a restore.")
    if not blob_present:
        blockers.append("No SHSH2 file was selected. A file's presence would not prove validity.")
    blockers.append("USBeyond has no demonstrated A15 exploit or validated A15 unsigned-restore method.")
    blockers.append("A15 SEP/baseband/Cryptex compatibility and personalized restore authorization are not validated.")
    return {
        "target": {"product_type": PRODUCT_TYPE, "version": TARGET_VERSION, "build": TARGET_BUILD},
        "firmware": firmware,
        "signing_lookup": signing,
        "checks": checks,
        "shsh2_file": str(shsh_path) if blob_present else None,
        "shsh2_validation": "NOT VALIDATED — presence is not proof that a blob matches this device, build, nonce, or restore requirements.",
        "result": "BLOCKED — research/preflight only",
        "blockers": blockers,
        "safety": "Read-only. No device communication, exploit, restore, erase, or firmware modification was performed.",
    }
