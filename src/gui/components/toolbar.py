"""Top studio action bar with resolver controls, upstream selector, tools, and privilege badge."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Callable

from src.gui.styles import (
    AMBER,
    BG_SURFACE,
    BORDER,
    CYBER_ICE,
    FONT_BODY_BOLD,
    FONT_MONO_SMALL,
    FONT_SMALL,
    TEXT_MUTED,
    TEXT_PRIMARY,
)
from src.models.dns_models import SinkholeMode

UPSTREAM_OPTIONS: dict[str, tuple[str, bool]] = {
    "1.1.1.1 (Cloudflare)": ("1.1.1.1", False),
    "8.8.8.8 (Google)": ("8.8.8.8", False),
    "9.9.9.9 (Quad9)": ("9.9.9.9", False),
    "Offline Lab Mode": ("127.0.0.1", True),
}

SINKHOLE_OPTIONS: dict[str, SinkholeMode] = {
    "0.0.0.0 / ::": SinkholeMode.ZERO_IP,
    "NXDOMAIN": SinkholeMode.NXDOMAIN,
}


class StudioToolbar(tk.Frame):
    """Studio command toolbar with server lifecycle, resolver parameters, and export actions."""

    def __init__(
        self,
        parent: tk.Widget,
        on_toggle_server: Callable[[], None],
        on_simulate_burst: Callable[[], None],
        on_flush_cache: Callable[[], None],
        on_export_csv: Callable[[], None],
        on_export_json: Callable[[], None],
        on_settings_changed: Callable[[], None],
        default_port: int = 53,
    ) -> None:
        super().__init__(parent, bg=BG_SURFACE, highlightbackground=BORDER, highlightthickness=1)

        self.port_var = tk.StringVar(value=str(default_port))
        self.upstream_var = tk.StringVar(value="1.1.1.1 (Cloudflare)")
        self.sinkhole_var = tk.StringVar(value="0.0.0.0 / ::")
        self._running = False

        # Left group: Server Controls
        left = tk.Frame(self, bg=BG_SURFACE)
        left.pack(side=tk.LEFT, padx=10, pady=8)

        self.start_btn = ttk.Button(
            left,
            text="▶ Start Resolver",
            style="Primary.TButton",
            command=on_toggle_server,
        )
        self.start_btn.pack(side=tk.LEFT, padx=(0, 8))

        tk.Label(left, text="Port:", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(4, 3)
        )
        self.port_entry = ttk.Entry(left, textvariable=self.port_var, width=6)
        self.port_entry.pack(side=tk.LEFT, padx=(0, 8))

        tk.Label(left, text="Upstream:", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(2, 3)
        )
        self.upstream_combo = ttk.Combobox(
            left,
            textvariable=self.upstream_var,
            values=list(UPSTREAM_OPTIONS.keys()),
            state="readonly",
            width=20,
        )
        self.upstream_combo.pack(side=tk.LEFT, padx=(0, 8))
        self.upstream_combo.bind("<<ComboboxSelected>>", lambda _e: on_settings_changed())

        tk.Label(left, text="Sinkhole:", bg=BG_SURFACE, fg=TEXT_MUTED, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(2, 3)
        )
        self.sinkhole_combo = ttk.Combobox(
            left,
            textvariable=self.sinkhole_var,
            values=list(SINKHOLE_OPTIONS.keys()),
            state="readonly",
            width=12,
        )
        self.sinkhole_combo.pack(side=tk.LEFT, padx=(0, 6))
        self.sinkhole_combo.bind("<<ComboboxSelected>>", lambda _e: on_settings_changed())

        # Right group: Tools & Elevation Badge
        right = tk.Frame(self, bg=BG_SURFACE)
        right.pack(side=tk.RIGHT, padx=10, pady=8)

        self.badge_label = tk.Label(
            right,
            text="🔓 STANDBY",
            bg="#1F2937",
            fg=AMBER,
            font=FONT_MONO_SMALL,
            padx=9,
            pady=4,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        self.badge_label.pack(side=tk.RIGHT, padx=(8, 0))

        ttk.Button(right, text="🧾 Audit JSON", command=on_export_json).pack(side=tk.RIGHT, padx=3)
        ttk.Button(right, text="📄 Query CSV", command=on_export_csv).pack(side=tk.RIGHT, padx=3)
        ttk.Button(right, text="🧹 Flush Cache", command=on_flush_cache).pack(side=tk.RIGHT, padx=3)
        self.sim_btn = ttk.Button(
            right,
            text="🧪 Simulate Traffic Burst",
            command=on_simulate_burst,
        )
        self.sim_btn.pack(side=tk.RIGHT, padx=(0, 3))

    def get_port(self, fallback: int = 53) -> int:
        try:
            port = int(self.port_var.get().strip())
            return port if 1 <= port <= 65535 else fallback
        except ValueError:
            return fallback

    def get_upstream_config(self) -> tuple[str, bool]:
        """Return `(upstream_host, offline_mode)` based on dropdown selection."""
        return UPSTREAM_OPTIONS.get(self.upstream_var.get(), ("1.1.1.1", False))

    def get_sinkhole_mode(self) -> SinkholeMode:
        return SINKHOLE_OPTIONS.get(self.sinkhole_var.get(), SinkholeMode.ZERO_IP)

    def set_running_state(self, running: bool, bound_port: int = 0, is_admin: bool = False) -> None:
        self._running = running
        if running:
            self.start_btn.configure(text="⏹ Stop Resolver", style="Danger.TButton")
            self.port_entry.configure(state="disabled")
            if bound_port == 53 and is_admin:
                self.badge_label.configure(
                    text=f"🛡️ PORT {bound_port} (ADMIN)",
                    fg=CYBER_ICE,
                    bg="#0C2233",
                )
            elif bound_port == 53:
                self.badge_label.configure(
                    text=f"🛡️ PORT {bound_port} (ACTIVE)",
                    fg=CYBER_ICE,
                    bg="#0C2233",
                )
            else:
                self.badge_label.configure(
                    text=f"🔓 PORT {bound_port} (USER)",
                    fg=AMBER,
                    bg="#2B1F0B",
                )
        else:
            self.start_btn.configure(text="▶ Start Resolver", style="Primary.TButton")
            self.port_entry.configure(state="normal")
            if is_admin:
                self.badge_label.configure(
                    text="🛡️ ADMIN READY (53)",
                    fg=TEXT_PRIMARY,
                    bg="#1F2937",
                )
            else:
                self.badge_label.configure(
                    text="🔓 USER MODE (5353)",
                    fg=AMBER,
                    bg="#2B1F0B",
                )
