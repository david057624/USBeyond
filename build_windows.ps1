$ErrorActionPreference = "Stop"
py -m pip install --upgrade pyinstaller
py -m PyInstaller --noconfirm --clean --windowed --name USBeyond --collect-submodules usbeyond usbeyond/app.py
Write-Host "Build complete. See the dist folder."
