"""USBeyond desktop GUI. Tkinter is included with standard Python on Windows."""
from __future__ import annotations
import json
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from .firmware import inspect_ipsw
from .profiles import get_profile
from .scanner import filtered_devices, scan_usb

class USBeyondApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("USBeyond")
        self.geometry("820x590")
        self.minsize(680, 480)
        self.report = None
        header = ttk.Frame(self, padding=16)
        header.pack(fill="x")
        ttk.Label(header, text="USBeyond", font=("Segoe UI", 22, "bold")).pack(anchor="w")
        ttk.Label(header, text="Apple silicon USB & firmware research — early read-only build").pack(anchor="w")
        actions = ttk.Frame(self, padding=(16, 4))
        actions.pack(fill="x")
        ttk.Button(actions, text="Scan USB devices", command=self.scan).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="A15 device profile", command=self.show_profile).pack(side="left", padx=8)
        ttk.Button(actions, text="Inspect IPSW", command=self.inspect_firmware).pack(side="left", padx=8)
        ttk.Button(actions, text="Save report", command=self.save_report).pack(side="left", padx=8)
        self.output = tk.Text(self, wrap="word", font=("Consolas", 10), padx=12, pady=12)
        self.output.pack(fill="both", expand=True, padx=16, pady=12)
        self.display("Welcome to USBeyond.\n\nRead-only USB inventory and offline IPSW metadata inspection.\n"
                     "This app does not exploit, jailbreak, restore, downgrade, or change your iPhone.")

    def display(self, text):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("end", text)
        self.output.configure(state="disabled")

    def scan(self):
        try:
            self.report = scan_usb()
            devices = filtered_devices(self.report)
            lines = [f"USB devices detected: {self.report['device_count']}",
                     f"Likely Apple-related matches: {len(devices)}", ""]
            for item in devices:
                lines.append(f"{item.get('name')}  VID:PID {item.get('vendor_id') or '????'}:{item.get('product_id') or '????'}  [{item.get('status')}]")
            if not devices:
                lines.append("No likely Apple-related devices found.")
            lines += ["", "A name such as 'Camera DFU Device' may refer to unrelated hardware.",
                      "A VID/PID match is not proof of device identity or exploitability."]
            self.display("\n".join(lines))
        except Exception as exc:
            messagebox.showerror("USB scan failed", str(exc))

    def show_profile(self):
        self.display(json.dumps(get_profile(), indent=2))

    def inspect_firmware(self):
        path = filedialog.askopenfilename(title="Select an IPSW", filetypes=[("iPhone firmware", "*.ipsw"), ("All files", "*.*")])
        if not path:
            return
        try:
            self.display(json.dumps(inspect_ipsw(path), indent=2))
        except Exception as exc:
            messagebox.showerror("IPSW inspection failed", str(exc))

    def save_report(self):
        if self.report is None:
            messagebox.showinfo("No scan report", "Run a USB scan first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON report", "*.json")])
        if path:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(self.report, handle, indent=2)
            messagebox.showinfo("Saved", f"Report saved to:\n{path}")

def main():
    USBeyondApp().mainloop()

if __name__ == "__main__":
    main()
