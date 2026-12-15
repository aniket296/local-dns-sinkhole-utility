"""5-card elevated DNS telemetry KPI strip."""

from __future__ import annotations

import tkinter as tk

from src.gui.styles import (
    AMBER,
    BG_CANVAS,
    BG_SURFACE,
    BORDER,
    CYBER_CRIMSON,
    CYBER_ICE,
    EMERALD,
    FONT_KPI_SUB,
    FONT_KPI_VALUE,
    FONT_SMALL,
    TEXT_MUTED,
    TEXT_PRIMARY,
)
from src.models.dns_models import ServerStats


class _KpiCard(tk.Frame):
    """Single elevated telemetry metric card with accent bar, value, and subtitle."""

    def __init__(self, parent: tk.Widget, title: str, accent_color: str) -> None:
        super().__init__(
            parent,
            bg=BG_SURFACE,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        # Top accent stripe
        tk.Frame(self, bg=accent_color, height=3).pack(fill=tk.X, side=tk.TOP)

        body = tk.Frame(self, bg=BG_SURFACE)
        body.pack(fill=tk.BOTH, expand=True, padx=12, pady=8)

        tk.Label(
            body,
            text=title.upper(),
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
            anchor="w",
        ).pack(fill=tk.X)

        self.value_var = tk.StringVar(value="0")
        self.value_label = tk.Label(
            body,
            textvariable=self.value_var,
            bg=BG_SURFACE,
            fg=accent_color,
            font=FONT_KPI_VALUE,
            anchor="w",
        )
        self.value_label.pack(fill=tk.X, pady=(2, 0))

        self.sub_var = tk.StringVar(value="—")
        tk.Label(
            body,
            textvariable=self.sub_var,
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_KPI_SUB,
            anchor="w",
        ).pack(fill=tk.X, pady=(2, 0))

    def set_values(self, value: str, subtitle: str) -> None:
        self.value_var.set(value)
        self.sub_var.set(subtitle)


class KpiStrip(tk.Frame):
    """Horizontal 5-card DNS telemetry strip."""

    def __init__(self, parent: tk.Widget) -> None:
        super().__init__(parent, bg=BG_CANVAS)

        self.card_total = _KpiCard(self, "Total Queries", TEXT_PRIMARY)
        self.card_blocked = _KpiCard(self, "Queries Blocked", CYBER_CRIMSON)
        self.card_cache = _KpiCard(self, "Cache Hit Rate", EMERALD)
        self.card_latency = _KpiCard(self, "Avg Latency", CYBER_ICE)
        self.card_rules = _KpiCard(self, "Active Filter Rules", AMBER)

        cards = [
            self.card_total,
            self.card_blocked,
            self.card_cache,
            self.card_latency,
            self.card_rules,
        ]
        for idx, card in enumerate(cards):
            self.columnconfigure(idx, weight=1, uniform="kpi")
            pad_left = 0 if idx == 0 else 8
            card.grid(row=0, column=idx, sticky="nsew", padx=(pad_left, 0))

    def update_metrics(
        self,
        stats: ServerStats,
        cache_size: int = 0,
        status_text: str = "Standby",
    ) -> None:
        self.card_total.set_values(
            f"{stats.total_queries:,}",
            f"Resolver: {status_text}",
        )
        self.card_blocked.set_values(
            f"{stats.blocked_queries:,}",
            f"{stats.blocked_pct:.1f}% sinkholed",
        )
        self.card_cache.set_values(
            f"{stats.cache_hit_pct:.1f}%",
            f"{cache_size:,} cached entries",
        )
        self.card_latency.set_values(
            f"{stats.avg_latency_ms:.2f} ms",
            f"Local: {stats.local_queries:,} | Fwd: {stats.forwarded_queries:,}",
        )
        self.card_rules.set_values(
            f"{stats.active_block_rules:,}",
            f"Allowlist: {stats.active_allow_rules:,} overrides",
        )
