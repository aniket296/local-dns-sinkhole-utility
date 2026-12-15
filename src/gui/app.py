"""Main Tkinter application shell for Local DNS Sinkhole & Ad Blocker Utility."""

from __future__ import annotations

import sys
import tkinter as tk
from pathlib import Path

from src.gui.components.kpi_strip import KpiStrip
from src.gui.components.toolbar import StudioToolbar
from src.gui.styles import BG_CANVAS, BG_SURFACE, BORDER, FONT_SMALL, TEXT_MUTED, apply_studio_theme
from src.models.dns_models import ServerStats
from src.utils.config import AppConfig
from src.utils.windows_dns import is_windows_admin


def _resolve_icon_path() -> Path | None:
    """Locate assets/app_icon.ico both in source tree and PyInstaller frozen bundles."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidate = Path(sys._MEIPASS) / "assets" / "app_icon.ico"
        if candidate.exists():
            return candidate
    project_root = Path(__file__).resolve().parent.parent.parent
    candidate = project_root / "assets" / "app_icon.ico"
    return candidate if candidate.exists() else None


class LocalDnsSinkholeApp:
    """High-DPI native Windows DNS Sinkhole Studio shell."""

    def __init__(self, root: tk.Tk, config: AppConfig | None = None) -> None:
        self.root = root
        self.config = config if config is not None else AppConfig.load()
        self.is_admin = is_windows_admin()

        self.root.title("Local DNS Sinkhole & Ad Blocker Utility")
        self.root.geometry("1280x820")
        self.root.minsize(1060, 680)

        icon_path = _resolve_icon_path()
        if icon_path is not None:
            try:
                self.root.iconbitmap(str(icon_path))
            except tk.TclError:
                pass

        self.style = apply_studio_theme(self.root)

        self.container = tk.Frame(self.root, bg=BG_CANVAS)
        self.container.pack(fill=tk.BOTH, expand=True, padx=12, pady=(10, 8))

        default_port = self.config.dns_preferred_port if self.is_admin else self.config.dns_fallback_port
        self.toolbar = StudioToolbar(
            self.container,
            on_toggle_server=self._on_toggle_server,
            on_simulate_burst=self._on_simulate_burst,
            on_flush_cache=self._on_flush_cache,
            on_export_csv=self._on_export_csv,
            on_export_json=self._on_export_json,
            on_settings_changed=self._on_settings_changed,
            default_port=default_port,
        )
        self.toolbar.pack(fill=tk.X, pady=(0, 10))
        self.toolbar.set_running_state(False, is_admin=self.is_admin)

        self.kpi_strip = KpiStrip(self.container)
        self.kpi_strip.pack(fill=tk.X, pady=(0, 10))
        self.kpi_strip.update_metrics(ServerStats(), cache_size=0, status_text="Standby")

        # Status bar
        self.status_var = tk.StringVar(value="Ready — click ▶ Start Resolver or 🧪 Simulate Traffic Burst.")
        status_bar = tk.Frame(
            self.root,
            bg=BG_SURFACE,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)
        tk.Label(
            status_bar,
            textvariable=self.status_var,
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
            anchor="w",
            padx=12,
            pady=4,
        ).pack(fill=tk.X)

    def _on_toggle_server(self) -> None:
        self.status_var.set("Resolver lifecycle hook ready.")

    def _on_simulate_burst(self) -> None:
        self.status_var.set("Traffic simulator hook ready.")

    def _on_flush_cache(self) -> None:
        self.status_var.set("Cache flush hook ready.")

    def _on_export_csv(self) -> None:
        self.status_var.set("CSV export hook ready.")

    def _on_export_json(self) -> None:
        self.status_var.set("JSON export hook ready.")

    def _on_settings_changed(self) -> None:
        self.status_var.set("Resolver settings updated.")
