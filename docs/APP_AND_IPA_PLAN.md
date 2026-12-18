# App and IPA architecture

## Windows first
The first desktop interface uses Tkinter and the standard library. It provides USB scanning, the A15 profile, offline IPSW inspection, and JSON report saving. Package it with build_windows.ps1.

## Linux next
The same core modules and UI are cross-platform. A Linux build can use the same Python entry point and a Linux PyInstaller build. Linux USB inventory requires lsusb / usbutils.

## iOS IPA later
An IPA is a separate iOS companion client, not a way to run desktop USB drivers or low-level host USB operations on an iPhone. iOS sandboxing and signing restrictions mean it cannot simply inherit Windows/Linux USB capabilities.

A future IPA could display research notes, inspect imported diagnostic JSON, manage compatibility checklists, and communicate with a desktop helper over an explicitly paired local connection. It cannot be promised to jailbreak or downgrade the phone.

## Add-on model
Potential future capabilities are separated from the base application. The jailbreak-research directory is metadata/documentation only and disabled. It remains unimplemented until a reproducible A15 exploit and clear compatibility/safety case exist.
