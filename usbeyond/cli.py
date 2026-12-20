"""Command-line interface for USBeyond."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .profiles import get_profile
from .scanner import filtered_devices, scan_usb


def _print_profile() -> None:
    print(json.dumps(get_profile(), indent=2))


def _print_scan(report: dict, include_all: bool) -> None:
    devices = filtered_devices(report, include_all)
    print(f"USBeyond scan: {report['device_count']} USB device(s) detected; {len(devices)} shown.")
    if not devices:
        print("No likely Apple/iPhone/DFU/Recovery devices found.")
        print("Tip: use --all to see every USB device reported by the operating system.")
        return
    for index, device in enumerate(devices, 1):
        vid = device.get("vendor_id") or "????"
        pid = device.get("product_id") or "????"
        status = device.get("status") or "unknown"
        print(f"{index}. {device.get('name') or 'Unknown'}  VID:PID {vid}:{pid}  [{status}]")
        if device.get("likely_apple_related") and vid == "05AC":
            print("   Apple vendor ID match.")
    print("Note: host inventory is not proof of device identity or exploitability.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="usbeyond", description="Read-only USB reconnaissance and offline Apple boot-chain research.")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("profile", help="show the initial iPhone 13 mini / A15 profile")
    scan_parser = sub.add_parser("scan", help="inventory USB devices")
    scan_parser.add_argument("--all", action="store_true", help="show all devices, not only likely Apple-related matches")
    scan_parser.add_argument("--json", metavar="PATH", help="also save the full report as JSON")
    dfu_info_parser = sub.add_parser("dfu-info", help="read Apple DFU identity using irecovery -q; sensitive IDs are redacted")
    dfu_info_parser.add_argument("--json", metavar="PATH", help="save the redacted identity report as JSON")
    review_parser = sub.add_parser("review-iboot-poc", help="statically review an iBoot PoC source file without executing it")
    review_parser.add_argument("source", help="path to candidate C/C++ source file")
    review_parser.add_argument("--device-ios", default="27.0", help="target iOS version for comparison (default: 27.0)")
    review_parser.add_argument("--json", metavar="PATH", help="save the review report as JSON")
    rom_parser = sub.add_parser("rom-audit", help="audit an A15 SecureROM image and published claim arithmetic offline")
    rom_parser.add_argument("rom", help="path to the raw SecureROM binary")
    rom_parser.add_argument("--base", default="0x100000000", help="ROM load base")
    rom_parser.add_argument("--expected-size", default="0x100000", help="expected image size")
    rom_parser.add_argument("--listing-csv", help="optional Ghidra listing CSV export")
    rom_parser.add_argument("--json", metavar="PATH", help="save the audit report as JSON")
    race_parser = sub.add_parser("dfu-race-model", help="model the candidate DFU GETSTATUS check/use interleaving offline")
    race_parser.add_argument("--destination-base", default="0x1FC050000")
    race_parser.add_argument("--bytes-received", default="0x10")
    race_parser.add_argument("--limit", default="0x370000")
    race_parser.add_argument("--length", default="0x20")
    race_parser.add_argument("--allowed-start", default="0x1FC050000")
    race_parser.add_argument("--allowed-end", default="0x1FC3C0000")
    race_parser.add_argument("--dfu-state", default="7")
    race_parser.add_argument("--interleave-getstatus", action="store_true", help="simulate GETSTATUS resetting bytes_received between check and copy")
    race_parser.add_argument("--json", metavar="PATH", help="save the model result as JSON")
    args = parser.parse_args(argv)

    command = args.command or "scan"
    if command == "profile":
        _print_profile()
        return 0
    if command == "dfu-info":
        from .dfu_info import query_dfu_identity, write_report
        try:
            report = query_dfu_identity()
            rendered = json.dumps(report, indent=2)
            print(rendered)
            if args.json:
                path = write_report(report, args.json)
                print(f"Redacted DFU identity report saved to: {path}")
            return 0
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"DFU identity query failed: {exc}")
            return 1
    if command == "review-iboot-poc":
        from .iboot_review import review_iboot_poc_file
        try:
            report = review_iboot_poc_file(args.source, args.device_ios)
            rendered = json.dumps(report, indent=2)
            print(rendered)
            if args.json:
                path = Path(args.json)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(rendered + "\n", encoding="utf-8")
                print(f"Review report saved to: {path}")
            return 0
        except (OSError, ValueError) as exc:
            print(f"PoC review failed: {exc}")
            return 1
    if command == "rom-audit":
        from .rom_audit import audit_rom_image
        try:
            report = audit_rom_image(
                args.rom,
                base=int(args.base, 0),
                expected_size=int(args.expected_size, 0),
                listing_csv=args.listing_csv,
            )
            rendered = json.dumps(report, indent=2)
            print(rendered)
            if args.json:
                path = Path(args.json)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(rendered + "\n", encoding="utf-8")
                print(f"ROM audit report saved to: {path}")
            return 0
        except (OSError, ValueError) as exc:
            print(f"ROM audit failed: {exc}")
            return 1
    if command == "dfu-race-model":
        from .dfu_race_model import simulate_dfu_copy
        try:
            result = simulate_dfu_copy(
                destination_base=int(args.destination_base, 0),
                bytes_received=int(args.bytes_received, 0),
                transfer_limit=int(args.limit, 0),
                chunk_length=int(args.length, 0),
                allowed_start=int(args.allowed_start, 0),
                allowed_end_exclusive=int(args.allowed_end, 0),
                dfu_state=int(args.dfu_state, 0),
                interleave_getstatus=args.interleave_getstatus,
            )
            rendered = json.dumps(result.to_dict(), indent=2)
            print(rendered)
            if args.json:
                path = Path(args.json)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(rendered + "\n", encoding="utf-8")
                print(f"DFU race model report saved to: {path}")
            return 0
        except (OSError, ValueError) as exc:
            print(f"DFU race model failed: {exc}")
            return 1
    try:
        report = scan_usb()
        _print_scan(report, getattr(args, "all", False))
        output = getattr(args, "json", None)
        if output:
            path = Path(output)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"Full JSON report saved to: {path}")
        return 0
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"USB scan failed: {exc}")
        return 1
