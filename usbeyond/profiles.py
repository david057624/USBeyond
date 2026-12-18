"""Known device/chip profiles. Values are research identifiers, not exploit support."""

PROFILES = {
    "iphone13mini": {
        "name": "iPhone 13 mini",
        "product_type": "iPhone14,4",
        "soc": "A15 Bionic",
        "soc_identifier": "T8110",
        "cpid": "0x8110",
        "board_config": "D16AP",
        "initial_scope": True,
        "notes": "Initial USBeyond research target. USB enumeration does not identify this profile by itself.",
    }
}


def get_profile(name: str = "iphone13mini") -> dict:
    """Return a copy of a known profile."""
    try:
        return dict(PROFILES[name.lower()])
    except KeyError as exc:
        raise ValueError(f"Unknown profile: {name}") from exc
