"""Deep Void-Graphite & Cyber Ice-Crimson visual theme for Local DNS Sinkhole Studio."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

# Bespoke Studio Palette
BG_CANVAS = "#0C0E12"       # Deep Void-Graphite Canvas
BG_SURFACE = "#151921"      # Elevated Panel / Card Surface
BG_SURFACE_ALT = "#1B212C"  # Hover / Secondary Surface
BG_INPUT = "#0F131A"        # Input / Entry Background
BORDER = "#262D3B"          # Structural Border / Divider

CYBER_ICE = "#38BDF8"       # Primary Brand Accent / Active Resolver & Allowed
CYBER_ICE_DARK = "#0284C7"
CYBER_CRIMSON = "#F43F5E"   # Secondary Accent / Sinkholed Ads, Telemetry & Malware
CYBER_CRIMSON_DARK = "#BE123C"
EMERALD = "#22C55E"         # Cache Hit / Allowlist Override Badge
AMBER = "#F59E0B"           # Local Static Override / Non-Admin Port Badge

TEXT_PRIMARY = "#F8FAFC"    # Primary Text
TEXT_MUTED = "#94A3B8"      # Muted Secondary Text

# Typography
FONT_FAMILY = "Segoe UI"
MONO_FAMILY = "Consolas"

FONT_TITLE = (FONT_FAMILY, 13, "bold")
FONT_SECTION = (FONT_FAMILY, 10, "bold")
FONT_BODY = (FONT_FAMILY, 9)
FONT_BODY_BOLD = (FONT_FAMILY, 9, "bold")
FONT_SMALL = (FONT_FAMILY, 8)
FONT_KPI_VALUE = (FONT_FAMILY, 18, "bold")
FONT_KPI_SUB = (FONT_FAMILY, 8)
FONT_MONO = (MONO_FAMILY, 9)
FONT_MONO_SMALL = (MONO_FAMILY, 8)


def apply_studio_theme(root: tk.Tk) -> ttk.Style:
    """Configure the clam ttk theme with Deep Void-Graphite & Cyber Ice-Crimson styling."""
    root.configure(bg=BG_CANVAS)
    style = ttk.Style(root)
    style.theme_use("clam")

    # Base widgets
    style.configure(".", background=BG_CANVAS, foreground=TEXT_PRIMARY, font=FONT_BODY)
    style.configure("TFrame", background=BG_CANVAS)
    style.configure("Surface.TFrame", background=BG_SURFACE)
    style.configure("Card.TFrame", background=BG_SURFACE, relief="flat")

    style.configure("TLabel", background=BG_CANVAS, foreground=TEXT_PRIMARY, font=FONT_BODY)
    style.configure("Surface.TLabel", background=BG_SURFACE, foreground=TEXT_PRIMARY, font=FONT_BODY)
    style.configure("Muted.TLabel", background=BG_SURFACE, foreground=TEXT_MUTED, font=FONT_SMALL)
    style.configure("Section.TLabel", background=BG_SURFACE, foreground=TEXT_PRIMARY, font=FONT_SECTION)
    style.configure("Title.TLabel", background=BG_SURFACE, foreground=CYBER_ICE, font=FONT_TITLE)

    # Buttons
    style.configure(
        "TButton",
        background=BG_SURFACE_ALT,
        foreground=TEXT_PRIMARY,
        bordercolor=BORDER,
        lightcolor=BG_SURFACE_ALT,
        darkcolor=BG_SURFACE_ALT,
        focuscolor=CYBER_ICE,
        padding=(10, 5),
        font=FONT_BODY_BOLD,
    )
    style.map(
        "TButton",
        background=[("active", BORDER), ("pressed", BG_INPUT), ("disabled", BG_SURFACE)],
        foreground=[("disabled", TEXT_MUTED)],
    )

    style.configure(
        "Primary.TButton",
        background=CYBER_ICE_DARK,
        foreground=TEXT_PRIMARY,
        bordercolor=CYBER_ICE,
        lightcolor=CYBER_ICE_DARK,
        darkcolor=CYBER_ICE_DARK,
        padding=(12, 5),
        font=FONT_BODY_BOLD,
    )
    style.map(
        "Primary.TButton",
        background=[("active", CYBER_ICE), ("pressed", "#0369A1")],
        foreground=[("active", BG_CANVAS)],
    )

    style.configure(
        "Danger.TButton",
        background=CYBER_CRIMSON_DARK,
        foreground=TEXT_PRIMARY,
        bordercolor=CYBER_CRIMSON,
        lightcolor=CYBER_CRIMSON_DARK,
        darkcolor=CYBER_CRIMSON_DARK,
        padding=(12, 5),
        font=FONT_BODY_BOLD,
    )
    style.map(
        "Danger.TButton",
        background=[("active", CYBER_CRIMSON), ("pressed", "#9F1239")],
        foreground=[("active", TEXT_PRIMARY)],
    )

    style.configure(
        "Success.TButton",
        background="#15803D",
        foreground=TEXT_PRIMARY,
        bordercolor=EMERALD,
        lightcolor="#15803D",
        darkcolor="#15803D",
        padding=(10, 5),
        font=FONT_BODY_BOLD,
    )
    style.map(
        "Success.TButton",
        background=[("active", EMERALD), ("pressed", "#166534")],
        foreground=[("active", BG_CANVAS)],
    )

    # Entries & Comboboxes
    style.configure(
        "TEntry",
        fieldbackground=BG_INPUT,
        foreground=TEXT_PRIMARY,
        insertcolor=CYBER_ICE,
        bordercolor=BORDER,
        lightcolor=BORDER,
        darkcolor=BORDER,
        padding=(6, 4),
    )
    style.configure(
        "TCombobox",
        fieldbackground=BG_INPUT,
        background=BG_SURFACE_ALT,
        foreground=TEXT_PRIMARY,
        arrowcolor=CYBER_ICE,
        bordercolor=BORDER,
        lightcolor=BORDER,
        darkcolor=BORDER,
        padding=(6, 4),
    )
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", BG_INPUT)],
        foreground=[("readonly", TEXT_PRIMARY)],
        selectbackground=[("readonly", BG_SURFACE_ALT)],
        selectforeground=[("readonly", TEXT_PRIMARY)],
    )

    # Combobox dropdown list colors
    root.option_add("*TCombobox*Listbox.background", BG_SURFACE)
    root.option_add("*TCombobox*Listbox.foreground", TEXT_PRIMARY)
    root.option_add("*TCombobox*Listbox.selectBackground", CYBER_ICE_DARK)
    root.option_add("*TCombobox*Listbox.selectForeground", TEXT_PRIMARY)

    # Notebook Tabs
    style.configure(
        "TNotebook",
        background=BG_CANVAS,
        bordercolor=BORDER,
        tabmargins=(2, 4, 2, 0),
    )
    style.configure(
        "TNotebook.Tab",
        background=BG_SURFACE,
        foreground=TEXT_MUTED,
        bordercolor=BORDER,
        lightcolor=BG_SURFACE,
        padding=(14, 7),
        font=FONT_BODY_BOLD,
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", BG_SURFACE_ALT), ("active", BG_SURFACE_ALT)],
        foreground=[("selected", CYBER_ICE), ("active", TEXT_PRIMARY)],
    )

    # Treeview
    style.configure(
        "Treeview",
        background=BG_INPUT,
        fieldbackground=BG_INPUT,
        foreground=TEXT_PRIMARY,
        bordercolor=BORDER,
        rowheight=24,
        font=FONT_MONO,
    )
    style.configure(
        "Treeview.Heading",
        background=BG_SURFACE,
        foreground=TEXT_MUTED,
        bordercolor=BORDER,
        relief="flat",
        font=FONT_BODY_BOLD,
        padding=(6, 5),
    )
    style.map(
        "Treeview",
        background=[("selected", "#1E3A5F")],
        foreground=[("selected", TEXT_PRIMARY)],
    )
    style.map(
        "Treeview.Heading",
        background=[("active", BG_SURFACE_ALT)],
        foreground=[("active", TEXT_PRIMARY)],
    )

    # Scrollbars
    style.configure(
        "Vertical.TScrollbar",
        background=BG_SURFACE_ALT,
        troughcolor=BG_CANVAS,
        bordercolor=BG_CANVAS,
        arrowcolor=TEXT_MUTED,
    )
    style.configure(
        "Horizontal.TScrollbar",
        background=BG_SURFACE_ALT,
        troughcolor=BG_CANVAS,
        bordercolor=BG_CANVAS,
        arrowcolor=TEXT_MUTED,
    )

    return style
