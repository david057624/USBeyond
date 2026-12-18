# USBeyond

Research framework for investigating USB-connected Apple devices and boot/restore interfaces across newer Apple silicon generations.

**Initial target:** iPhone 13 mini — A15 / T8110 / CPID 0x8110 / D16AP.  
**Long-term direction:** modular support for later Apple silicon generations (A16 and beyond).

> **Status: early research / read-only prototype.** USBeyond currently inventories devices exposed by the host operating system. It is not an exploit, jailbreak, bootrom tool, restore tool, or downgrade utility.

## What is here

- A small Python USB inventory scanner for Windows and Linux.
- A first-generation A15 device profile.
- Concise terminal output and optional JSON reports.
- Basic tests and research notes.

## Requirements

- Python 3.10 or newer.
- Windows 10/11: PowerShell (included with Windows).
- Linux: `lsusb` from the `usbutils` package.

No third-party Python packages are required.

## Run

From the repository root:

```powershell
py -m usbeyond
py -m usbeyond profile
py -m usbeyond scan
py -m usbeyond scan --all
py -m usbeyond scan --json reports/usb-scan.json
```

On Linux, use `python3 -m usbeyond` with the same arguments.

The default scan shows likely Apple/iPhone/DFU/Recovery matches only. `--all` includes every USB device reported by the host. JSON output can be saved for later comparison.

## Current limits

The scanner uses operating-system inventory interfaces only. It does **not** send USB control, bulk, or interrupt transfers; access device memory; exploit a vulnerability; alter boot state; or communicate with Apple's signing services. A device name containing “DFU” is not proof that the connected device is the target iPhone.

A successful USB inventory also does not imply that a device can be booted, restored, downgraded, or made to accept unsigned firmware. Those are separate research problems.

## Project layout

- `usbeyond/` — scanner, CLI, and chip profile data.
- `tests/` — small standard-library test suite.
- `docs/` — scope, safety boundaries, and research roadmap.
- `reports/` — destination for local scan reports (kept empty in Git).

## Development

```powershell
py -m unittest discover -s tests -v
```

Contributions should keep chip-specific knowledge in profiles and host/USB discovery code separate. Do not add unreviewed exploit payloads or destructive device operations.
