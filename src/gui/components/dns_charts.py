"""Pure-Tkinter Canvas charts: 60s Allowed vs. Sinkholed timeline and Top Blocked Domains."""

from __future__ import annotations

import tkinter as tk
from collections import deque

from src.gui.styles import (
    BG_CANVAS,
    BG_INPUT,
    BG_SURFACE,
    BORDER,
    CYBER_CRIMSON,
    CYBER_ICE,
    FONT_MONO_SMALL,
    FONT_SECTION,
    FONT_SMALL,
    TEXT_MUTED,
    TEXT_PRIMARY,
)


class DnsChartsPanel(tk.Frame):
    """Side-by-side native tk.Canvas telemetry visualizations responsive to resize."""

    def __init__(self, parent: tk.Widget, window_seconds: int = 60) -> None:
        super().__init__(parent, bg=BG_CANVAS)
        self.window_seconds = max(10, int(window_seconds))
        self._allowed_series: deque[int] = deque([0] * self.window_seconds, maxlen=self.window_seconds)
        self._blocked_series: deque[int] = deque([0] * self.window_seconds, maxlen=self.window_seconds)
        self._top_blocked: list[tuple[str, int]] = []

        self.columnconfigure(0, weight=3, uniform="charts")
        self.columnconfigure(1, weight=2, uniform="charts")
        self.rowconfigure(0, weight=1)

        # Left Panel: 60s Rolling Timeline
        left_card = tk.Frame(
            self,
            bg=BG_SURFACE,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        left_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        left_hdr = tk.Frame(left_card, bg=BG_SURFACE)
        left_hdr.pack(fill=tk.X, padx=10, pady=(8, 4))
        tk.Label(
            left_hdr,
            text="📈 Allowed vs. Sinkholed Queries (60s Rolling)",
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_SECTION,
            anchor="w",
        ).pack(side=tk.LEFT)

        legend = tk.Frame(left_hdr, bg=BG_SURFACE)
        legend.pack(side=tk.RIGHT)
        tk.Label(legend, text="● Allowed/Cached", bg=BG_SURFACE, fg=CYBER_ICE, font=FONT_SMALL).pack(
            side=tk.LEFT, padx=(0, 8)
        )
        tk.Label(legend, text="● Sinkholed", bg=BG_SURFACE, fg=CYBER_CRIMSON, font=FONT_SMALL).pack(
            side=tk.LEFT
        )

        self.timeline_canvas = tk.Canvas(
            left_card,
            bg=BG_INPUT,
            height=175,
            highlightthickness=0,
            bd=0,
        )
        self.timeline_canvas.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        self.timeline_canvas.bind("<Configure>", lambda _e: self._redraw_timeline())

        # Right Panel: Top Blocked Domains
        right_card = tk.Frame(
            self,
            bg=BG_SURFACE,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        right_card.grid(row=0, column=1, sticky="nsew")

        right_hdr = tk.Frame(right_card, bg=BG_SURFACE)
        right_hdr.pack(fill=tk.X, padx=10, pady=(8, 4))
        tk.Label(
            right_hdr,
            text="🚫 Top Blocked Domains",
            bg=BG_SURFACE,
            fg=TEXT_PRIMARY,
            font=FONT_SECTION,
            anchor="w",
        ).pack(side=tk.LEFT)
        tk.Label(
            right_hdr,
            text="Top 6",
            bg=BG_SURFACE,
            fg=TEXT_MUTED,
            font=FONT_SMALL,
        ).pack(side=tk.RIGHT)

        self.bars_canvas = tk.Canvas(
            right_card,
            bg=BG_INPUT,
            height=175,
            highlightthickness=0,
            bd=0,
        )
        self.bars_canvas.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        self.bars_canvas.bind("<Configure>", lambda _e: self._redraw_top_blocked())

    def push_tick(self, allowed_delta: int, blocked_delta: int, top_blocked: dict[str, int]) -> None:
        """Append one 1-second sample to the rolling timeline and refresh both charts."""
        self._allowed_series.append(max(0, int(allowed_delta)))
        self._blocked_series.append(max(0, int(blocked_delta)))
        self._top_blocked = sorted(top_blocked.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
        self._redraw_timeline()
        self._redraw_top_blocked()

    def update_top_blocked(self, top_blocked: dict[str, int]) -> None:
        """Update only the top blocked domains bar chart."""
        self._top_blocked = sorted(top_blocked.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
        self._redraw_top_blocked()

    def reset(self) -> None:
        """Reset series and top blocked chart to empty zero state."""
        self._allowed_series = deque([0] * self.window_seconds, maxlen=self.window_seconds)
        self._blocked_series = deque([0] * self.window_seconds, maxlen=self.window_seconds)
        self._top_blocked = []
        self._redraw_timeline()
        self._redraw_top_blocked()

    def _redraw_timeline(self) -> None:
        c = self.timeline_canvas
        c.delete("all")
        w = max(120, c.winfo_width())
        h = max(90, c.winfo_height())

        pad_l, pad_r, pad_t, pad_b = 38, 12, 14, 22
        plot_w = max(10, w - pad_l - pad_r)
        plot_h = max(10, h - pad_t - pad_b)

        max_val = max(
            4,
            max(self._allowed_series, default=0),
            max(self._blocked_series, default=0),
        )
        # Round max_val up to a clean multiple of 4 for crisp gridlines
        if max_val % 4 != 0:
            max_val += 4 - (max_val % 4)

        # Horizontal gridlines & Y-axis labels
        steps = 4
        for idx in range(steps + 1):
            frac = idx / steps
            y = pad_t + plot_h - (frac * plot_h)
            val = int(round(frac * max_val))
            c.create_line(pad_l, y, w - pad_r, y, fill="#1E2532", dash=(2, 3))
            c.create_text(
                pad_l - 6,
                y,
                text=str(val),
                fill=TEXT_MUTED,
                font=FONT_MONO_SMALL,
                anchor="e",
            )

        # X-axis labels
        for label, frac in (("-60s", 0.0), ("-30s", 0.5), ("Now", 1.0)):
            x = pad_l + frac * plot_w
            c.create_text(
                x,
                h - 8,
                text=label,
                fill=TEXT_MUTED,
                font=FONT_MONO_SMALL,
                anchor="center",
            )

        n = len(self._allowed_series)
        if n < 2:
            return

        def _points(series: deque[int]) -> list[float]:
            pts: list[float] = []
            denom = max(1, n - 1)
            for i, v in enumerate(series):
                x = pad_l + (i / denom) * plot_w
                y = pad_t + plot_h - (min(v, max_val) / max_val) * plot_h
                pts.extend((x, y))
            return pts

        allowed_pts = _points(self._allowed_series)
        blocked_pts = _points(self._blocked_series)

        c.create_line(*allowed_pts, fill=CYBER_ICE, width=2, smooth=True)
        c.create_line(*blocked_pts, fill=CYBER_CRIMSON, width=2, smooth=True)

        # Subtle dot on latest sample
        ax, ay = allowed_pts[-2], allowed_pts[-1]
        bx, by = blocked_pts[-2], blocked_pts[-1]
        c.create_oval(ax - 3, ay - 3, ax + 3, ay + 3, fill=CYBER_ICE, outline=BG_INPUT)
        c.create_oval(bx - 3, by - 3, bx + 3, by + 3, fill=CYBER_CRIMSON, outline=BG_INPUT)

    def _redraw_top_blocked(self) -> None:
        c = self.bars_canvas
        c.delete("all")
        w = max(120, c.winfo_width())
        h = max(90, c.winfo_height())

        if not self._top_blocked:
            c.create_text(
                w / 2,
                h / 2,
                text="No sinkholed domains yet.\nStart resolver or run Traffic Burst.",
                fill=TEXT_MUTED,
                font=FONT_SMALL,
                justify="center",
            )
            return

        pad_x = 12
        pad_y = 10
        count = len(self._top_blocked)
        row_h = max(22, (h - 2 * pad_y) / max(1, count))
        max_hits = max(1, max(hits for _, hits in self._top_blocked))
        bar_area_w = max(40, w - 2 * pad_x - 42)

        for idx, (domain, hits) in enumerate(self._top_blocked):
            y_top = pad_y + idx * row_h
            # Domain label above bar
            display_dom = domain if len(domain) <= 34 else f"{domain[:31]}..."
            c.create_text(
                pad_x,
                y_top + 6,
                text=display_dom,
                fill=TEXT_PRIMARY,
                font=FONT_MONO_SMALL,
                anchor="w",
            )

            # Bar track
            bar_y1 = y_top + 13
            bar_y2 = min(y_top + row_h - 4, bar_y1 + 9)
            c.create_rectangle(
                pad_x,
                bar_y1,
                pad_x + bar_area_w,
                bar_y2,
                fill="#1D2432",
                outline="",
            )

            # Crimson fill bar
            fill_w = max(4, (hits / max_hits) * bar_area_w)
            c.create_rectangle(
                pad_x,
                bar_y1,
                pad_x + fill_w,
                bar_y2,
                fill=CYBER_CRIMSON,
                outline="",
            )

            # Exact hit count label
            c.create_text(
                w - pad_x,
                (bar_y1 + bar_y2) / 2,
                text=str(hits),
                fill=CYBER_CRIMSON,
                font=FONT_MONO_SMALL,
                anchor="e",
            )
