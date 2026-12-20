"""USBeyond desktop GUI. Tkinter is included with standard Python on Windows."""
from __future__ import annotations

import json
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .downgrade import downgrade_preflight
from .firmware import inspect_ipsw
from .profiles import get_profile
from .scanner import filtered_devices, scan_usb


class USBeyondApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("USBeyond")
        self.geometry("900x640")
        self.minsize(700, 500)
        self.report = None
        self._preflight_running = False

        header = ttk.Frame(self, padding=16)
        header.pack(fill="x")
        ttk.Label(header, text="USBeyond", font=("Segoe UI", 22, "bold")).pack(anchor="w")
        ttk.Label(header, text="A15 iOS 17.3.1 downgrade research — read-only preflight build").pack(anchor="w")

        actions = ttk.Frame(self, padding=(16, 4))
        actions.pack(fill="x")
        self.preflight_button = ttk.Button(
            actions, text="Downgrade preflight", command=self.run_preflight
        )
        self.preflight_button.pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="Scan USB devices", command=self.scan).pack(side="left", padx=8)
        ttk.Button(actions, text="A15 device profile", command=self.show_profile).pack(side="left", padx=8)
        ttk.Button(actions, text="Inspect IPSW", command=self.inspect_firmware).pack(side="left", padx=8)
        ttk.Button(actions, text="Save report", command=self.save_report).pack(side="left", padx=8)

        self.status = ttk.Label(self, text="Ready", padding=(16, 2))
        self.status.pack(fill="x")
        self.output = tk.Text(self, wrap="word", font=("Consolas", 10), padx=12, pady=12)
        self.output.pack(fill="both", expand=True, padx=16, pady=12)
        self.display(
            "Welcome to USBeyond.\n\n"
            "Start with Downgrade preflight and select your iOS 17.3.1 IPSW. "
            "You can optionally select an SHSH2 file. Signing lookup uses the public ipsw.me index.\n\n"
            "This build is read-only: it does not exploit, restore, downgrade, or change your iPhone."
        )

    def display(self, text):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("end", text)
        self.output.configure(state="disabled")

    def run_preflight(self):
        if self._preflight_running:
            return
        ipsw = filedialog.askopenfilename(
            title="Select iOS 17.3.1 IPSW",
            filetypes=[("iPhone firmware", "*.ipsw"), ("All files", "*.*")],
        )
        if not ipsw:
            return
        blob = filedialog.askopenfilename(
            title="Optional: select an SHSH2 blob (Cancel to skip)",
            filetypes=[("SHSH2 blobs", "*.shsh2 *.shsh"), ("All files", "*.*")],
        )

        self._preflight_running = True
        self.preflight_button.configure(state="disabled")
        self.status.configure(text="Running preflight…")
        self.display("Inspecting IPSW and checking the public firmware index…")

        def worker():
            try:
                report = downgrade_preflight(ipsw, blob or None)
            except Exception as exc:
                self.after(0, lambda error=exc: self._finish_preflight(error=error))
            else:
                self.after(0, lambda result=report: self._finish_preflight(report=result))

        threading.Thread(target=worker, name="USBeyond-preflight", daemon=True).start()

    def _finish_preflight(self, report=None, error=None):
        self._preflight_running = False
        self.preflight_button.configure(state="normal")
        if error is not None:
            self.status.configure(text="Preflight failed")
            messagebox.showerror("Preflight failed", str(error))
            return
        self.report = report
        self.status.configure(text="Preflight complete — research only")
        self.display(json.dumps(report, indent=2))

    def scan(self):
        try:
            self.report = scan_usb()
            devices = filtered_devices(self.report)
            lines = [
                f"USB devices detected: {self.report['device_count']}",
                f"Likely Apple-related matches: {len(devices)}",
                "",
            ]
            for item in devices:
                lines.append(
                    f"{item.get('name')}  VID:PID "
                    f"{item.get('vendor_id') or '????'}:{item.get('product_id') or '????'} "
                    f"[{item.get('status')}]"
                )
            if not devices:
                lines.append("No likely Apple-related devices found.")
            lines += ["", "A VID/PID match is not proof of device identity or exploitability."]
            self.display("\n".join(lines))
        except Exception as exc:
            messagebox.showerror("USB scan failed", str(exc))

    def show_profile(self):
        self.display(json.dumps(get_profile(), indent=2))

    def inspect_firmware(self):
        path = filedialog.askopenfilename(
            title="Select an IPSW",
            filetypes=[("iPhone firmware", "*.ipsw"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            self.display(json.dumps(inspect_ipsw(path), indent=2))
        except Exception as exc:
            messagebox.showerror("IPSW inspection failed", str(exc))

    def save_report(self):
        if self.report is None:
            messagebox.showinfo("No report", "Run a scan or downgrade preflight first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON report", "*.json")],
        )
        if path:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(self.report, handle, indent=2)
            messagebox.showinfo("Saved", f"Report saved to:\n{path}")


def main():
    USBeyondApp().mainloop()


if __name__ == "__main__":
    main()
