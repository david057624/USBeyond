# USBeyond

Research framework for investigating USB-connected Apple devices and boot/restore interfaces across newer Apple silicon generations.

**Initial target:** iPhone 13 mini — A15 / T8110 / CPID 0x8110 / D16AP.  
**Long-term direction:** modular support for later Apple silicon generations (A16 and beyond).

> **Status: early research / read-only prototype.** USBeyond is not an exploit, jailbreak, restore tool, or downgrade utility.

## Included

- Windows/Linux read-only USB inventory scanner.
- A15 / T8110 device profile.
- Desktop GUI (Windows packaging script included).
- Offline IPSW BuildManifest inspector for iPhone14,4.
- JSON diagnostic reports.
- Optional add-on layout with a disabled jailbreak-research scaffold.
- Research scope, downgrade requirements, and roadmap.

## Requirements

- Python 3.10 or newer.
- Windows 10/11: PowerShell and Tkinter (included with standard Python).
- Linux: lsusb from the usbutils package; Tkinter package may need to be installed by the distribution.
- Optional: PyInstaller to package the Windows desktop app.

No third-party packages are needed for the core application.

## Windows desktop app

Run from the repository root:

```powershell
py usbeyond_gui.py
```

To build a standalone Windows desktop executable:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\\build_windows.ps1
```

The executable is created under dist\\USBeyond.

## Command line

```powershell
py -m usbeyond
py -m usbeyond profile
py -m usbeyond scan --all
py -m usbeyond scan --json reports/usb-scan.json
```

On Linux, use python3 instead of py. The GUI can also be started with python3 usbeyond_gui.py.

## IPSW inspection

Use the GUI's **Inspect IPSW** button to select a local IPSW. The inspector reads BuildManifest.plist and reports the product version, build number, and matching iPhone14,4 BuildIdentity entries. It does not contact Apple or determine whether a build is currently signed.

A matching BuildIdentity is not restore authorization. A valid personalized ticket, signing status, SEP/baseband compatibility, and a viable restore path are separate requirements.

## Add-ons and IPA

Optional future capabilities are kept separate from the base app. The jailbreak-research add-on is currently documentation/metadata only and disabled; it contains no exploit. An iOS IPA is planned only as a companion for viewing reports and research notes. It cannot perform the desktop's USB-host functions merely by being installed on an iPhone.

## Safety and current limitations

The scanner uses OS inventory only. It does not send raw USB transfers, access device memory, exploit vulnerabilities, change boot state, or restore firmware. A generic device label containing “DFU” is not proof that it is the target iPhone.

USBeyond currently has no demonstrated A15 bootrom exploit, jailbreak, restore-signing bypass, or downgrade implementation. See docs/DOWNGRADE_REALITY.md before drawing conclusions about iOS 17.3.1.

## Tests

```powershell
py -m unittest discover -s tests -v
```
