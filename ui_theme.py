"""Design system tokens for ServerPanel (modern dark obsidian theme)."""

from __future__ import annotations

import ctypes
import sys

# Palette — Obsidian Dark (Linear / Vercel inspired)
COLORS = {
    "bg_root": "#0B0E14",          # Deepest canvas
    "bg_sidebar": "#10151F",       # Elevated left sidebar
    "bg_card": "#151B26",          # Primary card surface
    "bg_card_hover": "#1B2333",    # Card hover surface
    "bg_input": "#0E131C",         # Input field background
    "bg_elevated": "#1C2434",      # Secondary button / pill surface
    "bg_elevated_hover": "#253045",
    "border": "#222C3E",           # Subtle 1px hairline border
    "border_strong": "#334155",    # Focused / prominent border

    # Text hierarchy
    "text_primary": "#F1F5F9",     # Crisp near-white
    "text_secondary": "#94A3B8",   # Muted slate
    "text_muted": "#64748B",       # Dim caption

    # Brand & Semantic accents
    "accent": "#3B82F6",           # Electric Blue
    "accent_hover": "#2563EB",
    "accent_soft": "#172554",
    "accent_text": "#93C5FD",

    "indigo_soft": "#1E1B4B",
    "indigo_text": "#A5B4FC",

    "success": "#10B981",          # Emerald
    "success_hover": "#059669",
    "success_soft": "#064E3B",
    "success_text": "#6EE7B7",

    "warning": "#F59E0B",          # Amber
    "warning_hover": "#D97706",
    "warning_soft": "#451A03",
    "warning_text": "#FCD34D",

    "danger": "#EF4444",           # Rose Red
    "danger_hover": "#DC2626",
    "danger_soft": "#450A0A",
    "danger_text": "#FCA5A5",

    "offline_soft": "#1E293B",
    "offline_text": "#94A3B8",
}

FONT_FAMILY = "Segoe UI"

FONTS = {
    "brand": (FONT_FAMILY, 19, "bold"),
    "brand_sub": (FONT_FAMILY, 11),
    "page_title": (FONT_FAMILY, 24, "bold"),
    "page_sub": (FONT_FAMILY, 13),
    "section_title": (FONT_FAMILY, 15, "bold"),
    "card_title": (FONT_FAMILY, 15, "bold"),
    "kpi_value": (FONT_FAMILY, 28, "bold"),
    "kpi_label": (FONT_FAMILY, 12, "bold"),
    "body": (FONT_FAMILY, 13),
    "body_bold": (FONT_FAMILY, 13, "bold"),
    "small": (FONT_FAMILY, 12),
    "small_bold": (FONT_FAMILY, 12, "bold"),
    "badge": (FONT_FAMILY, 11, "bold"),
    "mono": ("Consolas", 12),
    "nav": (FONT_FAMILY, 14, "bold"),
}


def metric_color(percent: float) -> str:
    """Return green/amber/red accent color based on load percentage."""
    if percent >= 85.0:
        return COLORS["danger"]
    if percent >= 65.0:
        return COLORS["warning"]
    return COLORS["success"]


def apply_dark_titlebar(window) -> None:
    """Enable native Windows 11 dark titlebar (DWMWA_USE_IMMERSIVE_DARK_MODE)."""
    if sys.platform != "win32":
        return
    try:
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        if not hwnd:
            hwnd = window.winfo_id()
        # Attribute 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Win10 20H1+ / Win11)
        value = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 20, ctypes.byref(value), ctypes.sizeof(value)
        )
        # Attribute 35 = DWMWA_CAPTION_COLOR (Win11) -> #0B0E14 in COLORREF (0x00BBGGRR)
        caption_color = ctypes.c_int(0x00140E0B)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 35, ctypes.byref(caption_color), ctypes.sizeof(caption_color)
        )
    except Exception:
        pass
