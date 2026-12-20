"""Offline IPSW BuildManifest inspection. Never modifies or restores a device."""
from __future__ import annotations

import plistlib
import zipfile
from pathlib import Path


def inspect_ipsw(path: str | Path, product_type: str = "iPhone14,4") -> dict:
    path = Path(path)
    if not zipfile.is_zipfile(path):
        raise ValueError("The selected file is not a readable ZIP/IPSW archive.")
    with zipfile.ZipFile(path) as archive:
        try:
            data = archive.read("BuildManifest.plist")
        except KeyError as exc:
            raise ValueError("BuildManifest.plist is missing from this IPSW.") from exc
    try:
        manifest = plistlib.loads(data)
    except Exception as exc:
        raise ValueError(f"Could not parse BuildManifest.plist: {exc}") from exc

    identities = []
    for identity in manifest.get("BuildIdentities", []):
        info = identity.get("Info") or {}
        # A missing ProductType is unknown, not a match. Accepting it can
        # incorrectly report firmware for another device as compatible.
        if info.get("ProductType") != product_type:
            continue
        identities.append({
            "variant": info.get("Variant") or info.get("RestoreBehavior"),
            "product_type": info["ProductType"],
            "board_id": identity.get("ApBoardID"),
            "chip_id": identity.get("ApChipID"),
            "security_domain": identity.get("ApSecurityDomain"),
            "identity_index": len(identities),
        })

    return {
        "file": path.name,
        "product_version": manifest.get("ProductVersion"),
        "build_version": manifest.get("ProductBuildVersion"),
        "product_type_requested": product_type,
        "supported_identity_count": len(identities),
        "identities": identities,
        "signing_status": "NOT CHECKED — local metadata cannot establish Apple's current signing status.",
        "restore_warning": "A matching BuildIdentity does not mean Apple signs this build or that a valid personalized ticket exists.",
    }
