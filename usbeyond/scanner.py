"""Read-only USB inventory using host operating-system tools.

No raw USB transfers are issued by this module.
"""
from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
from datetime import datetime, timezone

APPLE_VID = "05AC"
MATCH_WORDS = ("apple", "iphone", "ipad", "ipod", "dfu", "recovery", "idevice")


def _run(command: list[str]) -> str:
    result = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(detail or f"Command failed: {command[0]}")
    return result.stdout


def _redact(value: str) -> str:
    # Keep useful hardware IDs but hide serial-like USB instance suffixes.
    value = re.sub(r"(\\\\\\?\\USB#VID_[^#]+#)[^#]+", r"\\1<redacted>", value, flags=re.I)
    value = re.sub(r"(SERIALNUMBER=)[^&\\s]+", r"\\1<redacted>", value, flags=re.I)
    return value


def _windows_devices() -> list[dict]:
    # PowerShell returns PnP inventory only; it does not open the USB device.
    script = r"""
$ErrorActionPreference = 'Stop'
$items = Get-PnpDevice -PresentOnly | Where-Object {
  $_.InstanceId -match '^(USB|USBSTOR)\\' -or
  $_.FriendlyName -match 'USB|Apple|iPhone|iPad|DFU|Recovery'
} | ForEach-Object {
  [PSCustomObject]@{
    name = $_.FriendlyName
    instance_id = $_.InstanceId
    status = $_.Status
    class = $_.Class
  }
}
ConvertTo-Json -InputObject @($items) -Depth 3 -Compress
"""
    output = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script])
    parsed = json.loads(output) if output.strip() else []
    if isinstance(parsed, dict):
        parsed = [parsed]
    devices = []
    for item in parsed:
        instance = str(item.get("instance_id") or "")
        vid_match = re.search(r"VID_([0-9A-F]{4})", instance, re.I)
        pid_match = re.search(r"PID_([0-9A-F]{4})", instance, re.I)
        devices.append({
            "name": str(item.get("name") or "Unknown USB device"),
            "vendor_id": vid_match.group(1).upper() if vid_match else None,
            "product_id": pid_match.group(1).upper() if pid_match else None,
            "status": item.get("status"),
            "class": item.get("class"),
            "instance_id": _redact(instance),
        })
    return devices


def _linux_devices() -> list[dict]:
    if not shutil.which("lsusb"):
        raise RuntimeError("lsusb not found. Install usbutils, then retry.")
    output = _run(["lsusb"])
    devices = []
    for line in output.splitlines():
        match = re.search(r"ID ([0-9A-Fa-f]{4}):([0-9A-Fa-f]{4})\\s+(.*)$", line)
        if not match:
            continue
        devices.append({
            "name": match.group(3).strip(),
            "vendor_id": match.group(1).upper(),
            "product_id": match.group(2).upper(),
            "status": "present",
            "class": None,
            "instance_id": None,
        })
    return devices


def scan_usb() -> dict:
    system = platform.system()
    if system == "Windows":
        devices = _windows_devices()
    elif system == "Linux":
        devices = _linux_devices()
    else:
        raise RuntimeError(f"Unsupported operating system: {system}")
    for device in devices:
        name = (device.get("name") or "").lower()
        vid = (device.get("vendor_id") or "").upper()
        device["likely_apple_related"] = vid == APPLE_VID or any(word in name for word in MATCH_WORDS)
    return {
        "tool": "USBeyond",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "host_os": platform.platform(),
        "device_count": len(devices),
        "devices": devices,
    }


def filtered_devices(report: dict, include_all: bool = False) -> list[dict]:
    devices = report.get("devices", [])
    return devices if include_all else [d for d in devices if d.get("likely_apple_related")]
