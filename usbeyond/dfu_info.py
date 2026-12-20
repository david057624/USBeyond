"""Read-only Apple DFU identity query through libirecovery's irecovery CLI."""
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

SAFE_FIELDS = ("MODE", "PRODUCT", "CPID", "CPRV", "CPFM", "SCEP", "BDID", "IBFL")
SENSITIVE_FIELDS = {"ECID", "SRNM", "SERIAL", "SERIALNUMBER", "UDID", "IMEI"}


def parse_irecovery_query(output: str) -> dict[str, str]:
    """Parse irecovery -q output while excluding device-specific identifiers."""
    fields: dict[str, str] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().upper()
        value = value.strip()
        if not key or key in SENSITIVE_FIELDS:
            continue
        if key in SAFE_FIELDS and value:
            fields[key] = value
    return fields


def query_dfu_identity(executable: str = "irecovery") -> dict:
    """Run only the read-only irecovery query operation; never issue state changes."""
    path = shutil.which(executable)
    if not path:
        raise RuntimeError(
            "irecovery was not found. Install libirecovery/irecovery, connect the iPhone "
            "in DFU mode, then run this read-only query again."
        )
    result = subprocess.run(
        [path, "-q"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    output = result.stdout or ""
    if result.returncode != 0 and not output.strip():
        detail = (result.stderr or "").strip()
        raise RuntimeError(detail or "irecovery could not query an Apple device.")
    fields = parse_irecovery_query(output)
    if not fields:
        detail = (result.stderr or output).strip()
        raise RuntimeError(detail or "No recognised Apple DFU identity fields were returned.")
    return {
        "tool": "USBeyond",
        "source": "irecovery -q",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "read_only": True,
        "device_info": fields,
        "redacted_fields": sorted(SENSITIVE_FIELDS),
    }


def write_report(report: dict, destination: str | Path) -> Path:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return path
