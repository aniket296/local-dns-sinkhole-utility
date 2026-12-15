"""Application entry point for Local DNS Sinkhole & Ad Blocker Utility."""

from __future__ import annotations

import ctypes
import sys
import tkinter as tk

from src.gui.app import LocalDnsSinkholeApp
from src.utils.config import AppConfig


def enable_windows_high_dpi() -> None:
    """Enable per-monitor / system DPI awareness on Windows 10/11."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def main() -> None:
    """Launch the Local DNS Sinkhole & Ad Blocker Utility desktop studio."""
    enable_windows_high_dpi()
    config = AppConfig.load()
    root = tk.Tk()
    app = LocalDnsSinkholeApp(root, config=config)
    try:
        root.mainloop()
    finally:
        if app.server.is_running:
            app.server.stop()


if __name__ == "__main__":
    main()
