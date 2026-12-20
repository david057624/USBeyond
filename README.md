# USBeyond

A PC-powered research project inspired by usbliter8, focused on investigating whether newer Apple devices can be booted or downgraded through a direct USB connection to an ordinary computer.

**Initial target:** iPhone 13 mini — A15 / T8110 / CPID 0x8110 / D16AP.  
**Long-term direction:** modular support for additional Apple SoCs, added only when identifiers and techniques are verified.

> **Status: early research prototype.** USBeyond is not currently an exploit, bootrom payload loader, restore tool, or downgrade utility.

## Core project requirements

- **The PC is the controller.** Connect the iPhone directly to the computer with a normal USB cable.
- **No external hardware requirement.** No Raspberry Pi, Pico, RP2350, USB development board, or separate microcontroller is part of the intended design.
- **Windows first.** Linux/Fedora support follows once the Windows workflow is reliable.
- **A15 first.** The iPhone 13 mini is the first hardware target; later chips require their own verified profiles and research.
- **Downgrade first.** The objective is a usbliter8-style tethered boot/downgrade research tool, not a new jailbreak project.
- **Evidence-led development.** Distinguish working code from documented facts, unverified claims, and hypotheses.

## Current components

- Windows/Linux read-only USB inventory scanner.
- A15 / T8110 device profile.
- Windows desktop GUI.
- Offline IPSW BuildManifest inspector for iPhone14,4.
- Read-only downgrade preflight for iOS 17.3.1 (21D61), including firmware identity, third-party signing-index lookup, and SHSH2 file-presence checks.
- JSON diagnostic reports.
- Source-level audit of public A15 exploit claims (docs/A15_RESEARCH_AUDIT.md).
- Offline A15 SecureROM image auditor with Ghidra CSV anchor matching, ARM64 reference scanning, and memcpy call-site inventory (usbeyond/rom_audit.py).
- Disassembly-backed review of the published T8110 DFU memory-layout and TOCTOU claims (docs/A15_ROM_CLAIM_AUDIT.md).
- Offline model for the candidate DFU GETSTATUS check/use race (usbeyond/dfu_race_model.py).
- Windows build workflow and automated tests.

## Requirements

- Python 3.10 or newer.
- Windows 10/11: PowerShell and Tkinter (included with standard Python).
- Linux: lsusb from the usbutils package; Tkinter may need to be installed by the distribution.
- Optional: PyInstaller to package the Windows desktop app.
- Optional: libirecovery (`irecovery`) for the read-only DFU identity query.

No third-party packages are needed for the core application.

## Windows desktop app

Run from the repository root:

```powershell
py usbeyond_gui.py
```

Build the Windows app:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\build_windows.ps1
```

The executable folder is created under dist/USBeyond. A successful GitHub Actions build artifact is also available from the repository's Actions tab.

## Command line

```powershell
py -m usbeyond
py -m usbeyond profile
py -m usbeyond scan --all
py -m usbeyond scan --json reports/usb-scan.json
py -m usbeyond rom-audit path\to\t8110_secure_rom.bin --json reports\a15-rom-audit.json
py -m usbeyond dfu-race-model --interleave-getstatus
py -m usbeyond dfu-info --json reports\d16ap-dfu-info.json
```

To include a Ghidra listing export:

```powershell
py -m usbeyond rom-audit path\to\t8110_secure_rom.bin --listing-csv path\to\listing.csv --json reports\a15-rom-audit.json
```

On Linux, use python3 instead of py.

## IPSW inspection

Use the GUI's **Inspect IPSW** button to select a local IPSW. The inspector reads BuildManifest.plist and reports the product version, build number, and matching iPhone14,4 BuildIdentity entries. It does not contact Apple or determine whether a build is currently signed.

A matching BuildIdentity is not restore authorization. A valid personalized ticket, signing status, SEP/baseband compatibility, and a viable restore path are separate requirements.

## Current limitations

The USB scanner uses operating-system inventory only. The optional `dfu-info` command invokes only `irecovery -q` to read DFU identity fields and redacts ECID/serial identifiers. Neither command accesses device memory, exploits vulnerabilities, changes boot state, or restores firmware.

USBeyond currently has no demonstrated A15 BootROM exploit, payload loader, PC-level low-level USB transport, signing bypass, or downgrade implementation. The new ROM auditor is a static-analysis aid, not an exploit. In particular, ordinary USB enumeration is not equivalent to the low-level USB control needed by some BootROM exploits.

See:
- docs/PC_ONLY_ARCHITECTURE.md
- docs/DOWNGRADE_REALITY.md
- docs/RESEARCH_SCOPE.md
- docs/A15_ROM_CLAIM_AUDIT.md

## Tests

```powershell
py -m unittest discover -s tests -v
```

# IMPORTANT

USBeyond is an early research project and does not currently provide a working exploit or downgrade.
