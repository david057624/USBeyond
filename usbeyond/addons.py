"""Metadata-only discovery contract for optional USBeyond add-ons."""
from pathlib import Path
ADDON_ROOT = Path(__file__).resolve().parent.parent / "addons"
def list_addons() -> list[dict]:
    if not ADDON_ROOT.exists():
        return []
    return [{"id": p.parent.name, "manifest": str(p)} for p in sorted(ADDON_ROOT.glob("*/addon.json"))]
