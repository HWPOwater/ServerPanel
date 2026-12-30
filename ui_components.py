"""Reusable styled UI components: pills, modals, and floating toast notifications."""

from __future__ import annotations

from typing import Callable

import customtkinter as ctk

from ui_theme import COLORS, FONTS, apply_dark_titlebar


class StatusPill(ctk.CTkFrame):
    """Compact rounded badge pill."""

    def __init__(
        self,
        master,
        text: str,
        fg_color: str,
        text_color: str,
        border_color: str | None = None,
        **kwargs,
    ) -> None:
        super().__init__(
            master,
            fg_color=fg_color,
            corner_radius=999,
            border_width=1 if border_color else 0,
            border_color=border_color or fg_color,
            **kwargs,
        )
        self.label = ctk.CTkLabel(
            self,
            text=text,
            font=FONTS["badge"],
            text_color=text_color,
            height=20,
        )
        self.label.pack(padx=10, pady=2)

    def configure_pill(
        self,
        text: str,
        fg_color: str,
        text_color: str,
        border_color: str | None = None,
    ) -> None:
        self.configure(
            fg_color=fg_color,
            border_width=1 if border_color else 0,
            border_color=border_color or fg_color,
        )
        self.label.configure(text=text, text_color=text_color)


class ToastManager:
    """Non-blocking sleek floating toast notifications in bottom-right of root window."""

    def __init__(self, root: ctk.CTk) -> None:
        self.root = root
        self._active_toast: ctk.CTkFrame | None = None
        self._after_id: str | None = None

    def show(self, message: str, kind: str = "info", duration_ms: int = 3800) -> None:
        if self._after_id is not None:
            try:
                self.root.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None

        if self._active_toast is not None:
            try:
                self._active_toast.destroy()
            except Exception:
                pass
            self._active_toast = None

        palette = {
            "success": (COLORS["success_soft"], COLORS["success"], "✓", COLORS["success_text"]),
            "error": (COLORS["danger_soft"], COLORS["danger"], "✕", COLORS["danger_text"]),
            "warning": (COLORS["warning_soft"], COLORS["warning"], "!", COLORS["warning_text"]),
            "info": (COLORS["bg_card_hover"], COLORS["accent"], "i", COLORS["text_primary"]),
        }
        bg, border, icon, txt_color = palette.get(kind, palette["info"])

        toast = ctk.CTkFrame(
            self.root,
            fg_color=bg,
            border_color=border,
            border_width=1,
            corner_radius=12,
        )
        inner = ctk.CTkFrame(toast, fg_color="transparent")
        inner.pack(padx=16, pady=12)

        badge = ctk.CTkLabel(
            inner,
            text=icon,
            width=24,
            height=24,
            corner_radius=12,
            fg_color=border,
            text_color="#FFFFFF",
            font=FONTS["small_bold"],
        )
        badge.pack(side="left", padx=(0, 10))

        lbl = ctk.CTkLabel(
            inner,
            text=message,
            font=FONTS["body"],
            text_color=txt_color,
            wraplength=360,
            justify="left",
        )
        lbl.pack(side="left")

        toast.place(relx=1.0, rely=1.0, x=-24, y=-24, anchor="se")
        toast.lift()
        self._active_toast = toast
        self._after_id = self.root.after(duration_ms, self._dismiss)

    def _dismiss(self) -> None:
        self._after_id = None
        if self._active_toast is not None:
            try:
                self._active_toast.destroy()
            except Exception:
                pass
            self._active_toast = None


class BaseModal(ctk.CTkToplevel):
    """Dark-themed modal dialog centered over parent window."""

    def __init__(
        self,
        parent,
        title: str,
        width: int = 460,
        height: int = 240,
        resizable: bool = False,
    ) -> None:
        super().__init__(parent)
        self.title(title)
        self.configure(fg_color=COLORS["bg_root"])
        self.resizable(resizable, resizable)
        self.transient(parent)
        self.grab_set()

        # Center over parent window
        parent.update_idletasks()
        px = parent.winfo_rootx()
        py = parent.winfo_rooty()
        pw = parent.winfo_width()
        ph = parent.winfo_height()
        x = max(20, px + (pw - width) // 2)
        y = max(20, py + (ph - height) // 2)
        self.geometry(f"{width}x{height}+{x}+{y}")

        self.bind("<Escape>", lambda _e: self._on_escape())
        self.after(10, lambda: apply_dark_titlebar(self))

    def _on_escape(self) -> None:
        self.destroy()


def show_message_modal(
    parent,
    title: str,
    message: str,
    kind: str = "info",
) -> None:
    """Show a clean dark-themed modal alert for errors, warnings, or info."""
    accent_map = {
        "error": (COLORS["danger"], COLORS["danger_soft"], "✕"),
        "warning": (COLORS["warning"], COLORS["warning_soft"], "!"),
        "success": (COLORS["success"], COLORS["success_soft"], "✓"),
        "info": (COLORS["accent"], COLORS["accent_soft"], "i"),
    }
    accent, soft_bg, symbol = accent_map.get(kind, accent_map["info"])

    # Estimate modal height based on message length
    line_count = max(2, message.count("\n") + 1 + len(message) // 52)
    height = min(420, max(210, 145 + line_count * 22))

    modal = BaseModal(parent, title=title, width=480, height=height)

    card = ctk.CTkFrame(
        modal,
        fg_color=COLORS["bg_card"],
        border_color=COLORS["border"],
        border_width=1,
        corner_radius=14,
    )
    card.pack(fill="both", expand=True, padx=18, pady=18)

    header = ctk.CTkFrame(card, fg_color="transparent")
    header.pack(fill="x", padx=20, pady=(18, 10))

    icon_lbl = ctk.CTkLabel(
        header,
        text=symbol,
        width=32,
        height=32,
        corner_radius=16,
        fg_color=soft_bg,
        text_color=accent,
        font=(FONTS["section_title"][0], 15, "bold"),
    )
    icon_lbl.pack(side="left", padx=(0, 12))

    title_lbl = ctk.CTkLabel(
        header,
        text=title,
        font=FONTS["section_title"],
        text_color=COLORS["text_primary"],
    )
    title_lbl.pack(side="left")

    msg_lbl = ctk.CTkLabel(
        card,
        text=message,
        font=FONTS["body"],
        text_color=COLORS["text_secondary"],
        wraplength=400,
        justify="left",
        anchor="w",
    )
    msg_lbl.pack(fill="both", expand=True, padx=20, pady=(0, 14))

    btn_row = ctk.CTkFrame(card, fg_color="transparent")
    btn_row.pack(fill="x", padx=20, pady=(0, 18))

    ok_btn = ctk.CTkButton(
        btn_row,
        text="Понятно",
        width=120,
        height=36,
        corner_radius=10,
        fg_color=accent,
        hover_color=accent,
        font=FONTS["body_bold"],
        command=modal.destroy,
    )
    ok_btn.pack(side="right")
    ok_btn.focus_set()


def show_confirm_modal(
    parent,
    title: str,
    message: str,
    confirm_text: str = "Подтвердить",
    danger: bool = False,
    on_confirm: Callable[[], None] | None = None,
) -> None:
    """Show a dark confirmation modal with Cancel and Confirm buttons."""
    accent = COLORS["danger"] if danger else COLORS["accent"]
    accent_hover = COLORS["danger_hover"] if danger else COLORS["accent_hover"]

    line_count = max(2, message.count("\n") + 1 + len(message) // 50)
    height = min(360, max(215, 145 + line_count * 22))
    modal = BaseModal(parent, title=title, width=460, height=height)

    card = ctk.CTkFrame(
        modal,
        fg_color=COLORS["bg_card"],
        border_color=COLORS["border"],
        border_width=1,
        corner_radius=14,
    )
    card.pack(fill="both", expand=True, padx=18, pady=18)

    ctk.CTkLabel(
        card,
        text=title,
        font=FONTS["section_title"],
        text_color=COLORS["text_primary"],
        anchor="w",
    ).pack(fill="x", padx=20, pady=(18, 8))

    ctk.CTkLabel(
        card,
        text=message,
        font=FONTS["body"],
        text_color=COLORS["text_secondary"],
        wraplength=390,
        justify="left",
        anchor="w",
    ).pack(fill="both", expand=True, padx=20, pady=(0, 16))

    btn_row = ctk.CTkFrame(card, fg_color="transparent")
    btn_row.pack(fill="x", padx=20, pady=(0, 18))

    def _confirm() -> None:
        modal.destroy()
        if on_confirm:
            on_confirm()

    ctk.CTkButton(
        btn_row,
        text=confirm_text,
        width=136,
        height=36,
        corner_radius=10,
        fg_color=accent,
        hover_color=accent_hover,
        font=FONTS["body_bold"],
        command=_confirm,
    ).pack(side="right", padx=(10, 0))

    ctk.CTkButton(
        btn_row,
        text="Отмена",
        width=100,
        height=36,
        corner_radius=10,
        fg_color=COLORS["bg_elevated"],
        hover_color=COLORS["bg_elevated_hover"],
        text_color=COLORS["text_primary"],
        font=FONTS["body"],
        command=modal.destroy,
    ).pack(side="right")


def show_export_done_modal(
    parent,
    title: str,
    message: str,
    on_open_folder: Callable[[], None],
    kind: str = "success",
) -> None:
    """Show a dark completion modal with an 'Открыть папку' button."""
    accent = COLORS["warning"] if kind == "warning" else COLORS["success"]
    soft_bg = COLORS["warning_soft"] if kind == "warning" else COLORS["success_soft"]
    symbol = "!" if kind == "warning" else "✓"

    line_count = max(3, message.count("\n") + 1 + len(message) // 52)
    height = min(440, max(230, 155 + line_count * 22))
    modal = BaseModal(parent, title=title, width=500, height=height)

    card = ctk.CTkFrame(
        modal,
        fg_color=COLORS["bg_card"],
        border_color=COLORS["border"],
        border_width=1,
        corner_radius=14,
    )
    card.pack(fill="both", expand=True, padx=18, pady=18)

    header = ctk.CTkFrame(card, fg_color="transparent")
    header.pack(fill="x", padx=20, pady=(18, 10))

    ctk.CTkLabel(
        header,
        text=symbol,
        width=32,
        height=32,
        corner_radius=16,
        fg_color=soft_bg,
        text_color=accent,
        font=(FONTS["section_title"][0], 15, "bold"),
    ).pack(side="left", padx=(0, 12))

    ctk.CTkLabel(
        header,
        text=title,
        font=FONTS["section_title"],
        text_color=COLORS["text_primary"],
    ).pack(side="left")

    ctk.CTkLabel(
        card,
        text=message,
        font=FONTS["body"],
        text_color=COLORS["text_secondary"],
        wraplength=420,
        justify="left",
        anchor="w",
    ).pack(fill="both", expand=True, padx=20, pady=(0, 14))

    btn_row = ctk.CTkFrame(card, fg_color="transparent")
    btn_row.pack(fill="x", padx=20, pady=(0, 18))

    def _open() -> None:
        modal.destroy()
        on_open_folder()

    ctk.CTkButton(
        btn_row,
        text="📁 Открыть папку",
        width=160,
        height=36,
        corner_radius=10,
        fg_color=COLORS["accent"],
        hover_color=COLORS["accent_hover"],
        text_color="#FFFFFF",
        font=FONTS["body_bold"],
        command=_open,
    ).pack(side="right", padx=(10, 0))

    ctk.CTkButton(
        btn_row,
        text="Закрыть",
        width=100,
        height=36,
        corner_radius=10,
        fg_color=COLORS["bg_elevated"],
        hover_color=COLORS["bg_elevated_hover"],
        text_color=COLORS["text_primary"],
        font=FONTS["body"],
        command=modal.destroy,
    ).pack(side="right")
