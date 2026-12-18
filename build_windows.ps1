$ErrorActionPreference = "Stop"
py -m pip install --upgrade pyinstaller
py -m PyInstaller --noconfirm --clean --windowed --name USBeyond usbeyond_gui.py
Write-Host "Build complete: dist\\USBeyond\\USBeyond.exe"
