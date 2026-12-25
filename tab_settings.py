"""Tab 3: Configuration form and Keenetic RCI connection test."""

from __future__ import annotations

import threading
from typing import Callable

import customtkinter as ctk

from config_manager import ConfigManager
from keenetic_api import KeeneticAPI
from ui_components import StatusPill, ToastManager, show_message_modal
from ui_theme import COLORS, FONTS


class SettingsTab(ctk.CTkFrame):
    """Settings tab persisted in config.json next to ServerPanel.exe."""

    def __init__(
        self,
        master,
        config: ConfigManager,
        toast: ToastManager,
        on_config_saved: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self.config = config
        self.toast = toast
        self.on_config_saved = on_config_saved
        self._testing = False

        # Header
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=28, pady=(24, 14))

        ctk.CTkLabel(
            header,
            text="Настройки",
            font=FONTS["page_title"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        ctk.CTkLabel(
            header,
            text="Параметры роутера Keenetic, WireGuard и сервера Windows сохраняются в config.json.",
            font=FONTS["page_sub"],
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(2, 0))

        # Scrollable form area
        self.scroll = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color=COLORS["bg_elevated"],
            scrollbar_button_hover_color=COLORS["border_strong"],
        )
        self.scroll.pack(fill="both", expand=True, padx=22, pady=(0, 12))

        self.entries: dict[str, ctk.CTkEntry] = {}

        # Card 1: Keenetic & WireGuard
        router_card = ctk.CTkFrame(
            self.scroll,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=14,
        )
        router_card.pack(fill="x", padx=6, pady=(0, 14))

        rc_head = ctk.CTkFrame(router_card, fg_color="transparent")
        rc_head.pack(fill="x", padx=22, pady=(18, 12))

        ctk.CTkLabel(
            rc_head,
            text="Роутер Keenetic и WireGuard",
            font=FONTS["section_title"],
            text_color=COLORS["text_primary"],
        ).pack(side="left")

        self.keenetic_status_pill = StatusPill(
            rc_head,
            text="● Не проверено",
            fg_color=COLORS["offline_soft"],
            text_color=COLORS["offline_text"],
        )
        self.keenetic_status_pill.pack(side="right")

        grid1 = ctk.CTkFrame(router_card, fg_color="transparent")
        grid1.pack(fill="x", padx=22, pady=(0, 18))
        grid1.grid_columnconfigure(0, weight=1, uniform="col")
        grid1.grid_columnconfigure(1, weight=1, uniform="col")

        self._add_field(grid1, "router_ip", "IP роутера Keenetic", "192.168.1.1", row=0, col=0)
        self._add_field(grid1, "router_login", "Логин роутера", "admin", row=0, col=1)
        self._add_password_field(grid1, "router_password", "Пароль роутера", row=1, col=0)
        self._add_field(
            grid1, "wg_interface_name", "Имя WG-интерфейса на роутере", "keenetic_server", row=1, col=1
        )
        self._add_field(
            grid1,
            "wg_endpoint",
            "Внешний Endpoint WireGuard",
            "greymebelarz.keenetic.pro:51820",
            row=2,
            col=0,
        )
        self._add_field(
            grid1,
            "wg_server_public_key",
            "Публичный ключ сервера WireGuard",
            "Подтянется автоматически при проверке связи",
            row=2,
            col=1,
        )

        # Card 2: Windows Server
        srv_card = ctk.CTkFrame(
            self.scroll,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=14,
        )
        srv_card.pack(fill="x", padx=6, pady=(0, 14))

        ctk.CTkLabel(
            srv_card,
            text="Параметры сервера Windows",
            font=FONTS["section_title"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(18, 12))

        grid2 = ctk.CTkFrame(srv_card, fg_color="transparent")
        grid2.pack(fill="x", padx=22, pady=(0, 18))
        grid2.grid_columnconfigure(0, weight=1, uniform="col")
        grid2.grid_columnconfigure(1, weight=1, uniform="col")

        self._add_field(grid2, "server_ip", "IP сервера (для .rdp и AllowedIPs)", "192.168.1.110", row=0, col=0)
        self._add_field(grid2, "shared_folder", "Путь к общей папке", r"C:\Shared", row=0, col=1)
        self._add_field(
            grid2,
            "yandex_disk_folder",
            "Путь к папке Яндекс Диска",
            r"C:\Yandex.Disk",
            row=1,
            col=0,
        )
        self._add_field(
            grid2,
            "yandex_disk_owner",
            "Аккаунт владельца Яндекс Диска",
            "Boss-X",
            row=1,
            col=1,
        )

        # Bottom action bar
        action_bar = ctk.CTkFrame(self, fg_color="transparent")
        action_bar.pack(fill="x", padx=28, pady=(4, 22))

        self.test_btn = ctk.CTkButton(
            action_bar,
            text="🔌 Проверить связь с Keenetic",
            width=235,
            height=42,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            border_color=COLORS["border_strong"],
            border_width=1,
            text_color=COLORS["text_primary"],
            font=FONTS["body_bold"],
            command=self._test_keenetic,
        )
        self.test_btn.pack(side="left")

        self.save_btn = ctk.CTkButton(
            action_bar,
            text="💾 Сохранить настройки",
            width=205,
            height=42,
            corner_radius=10,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            font=FONTS["body_bold"],
            command=self._save_settings,
        )
        self.save_btn.pack(side="right")

        self._load_values()

    def _add_field(
        self,
        parent: ctk.CTkFrame,
        key: str,
        label: str,
        placeholder: str,
        row: int,
        col: int,
    ) -> None:
        pad_x = (0, 10) if col == 0 else (10, 0)
        box = ctk.CTkFrame(parent, fg_color="transparent")
        box.grid(row=row, column=col, sticky="ew", padx=pad_x, pady=7)

        ctk.CTkLabel(
            box,
            text=label,
            font=FONTS["small_bold"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", pady=(0, 5))

        entry = ctk.CTkEntry(
            box,
            placeholder_text=placeholder,
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
        )
        entry.pack(fill="x")
        self.entries[key] = entry

    def _add_password_field(
        self,
        parent: ctk.CTkFrame,
        key: str,
        label: str,
        row: int,
        col: int,
    ) -> None:
        pad_x = (0, 10) if col == 0 else (10, 0)
        box = ctk.CTkFrame(parent, fg_color="transparent")
        box.grid(row=row, column=col, sticky="ew", padx=pad_x, pady=7)

        ctk.CTkLabel(
            box,
            text=label,
            font=FONTS["small_bold"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", pady=(0, 5))

        row_frame = ctk.CTkFrame(box, fg_color="transparent")
        row_frame.pack(fill="x")

        entry = ctk.CTkEntry(
            row_frame,
            placeholder_text="Пароль от веб-интерфейса роутера",
            show="•",
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
        )
        entry.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self._pwd_visible = False

        def toggle() -> None:
            self._pwd_visible = not self._pwd_visible
            entry.configure(show="" if self._pwd_visible else "•")
            eye_btn.configure(text="🙈" if self._pwd_visible else "👁")

        eye_btn = ctk.CTkButton(
            row_frame,
            text="👁",
            width=40,
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
            command=toggle,
        )
        eye_btn.pack(side="right")
        self.entries[key] = entry

    def _load_values(self) -> None:
        data = self.config.all()
        for key, entry in self.entries.items():
            entry.delete(0, "end")
            val = str(data.get(key, "") or "")
            if val:
                entry.insert(0, val)

    def _collect_values(self) -> dict[str, str]:
        return {key: entry.get().strip() for key, entry in self.entries.items()}

    def _save_settings(self) -> None:
        values = self._collect_values()
        try:
            self.config.save(values)
            self.toast.show("Настройки сохранены в config.json", "success")
            if self.on_config_saved:
                self.on_config_saved()
        except Exception as exc:
            show_message_modal(
                self.winfo_toplevel(), "Ошибка сохранения", f"Не удалось сохранить config.json:\n{exc}", "error"
            )

    def _test_keenetic(self) -> None:
        if self._testing:
            return
        values = self._collect_values()
        self._testing = True
        self.test_btn.configure(state="disabled", text="Проверка связи...")
        self.keenetic_status_pill.configure_pill(
            "● Подключение...", COLORS["accent_soft"], COLORS["accent_text"]
        )

        def worker() -> None:
            try:
                api = KeeneticAPI(
                    ip=values.get("router_ip", ""),
                    login=values.get("router_login", ""),
                    password=values.get("router_password", ""),
                )
                iface = api.test_connection(values.get("wg_interface_name") or "keenetic_server")
                self.after(0, lambda: self._on_test_success(iface.interface_id, iface.description, iface.public_key))
            except Exception as exc:
                self.after(0, lambda: self._on_test_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_test_success(self, iface_id: str, description: str, public_key: str) -> None:
        self._testing = False
        self.test_btn.configure(state="normal", text="🔌 Проверить связь с Keenetic")
        self.keenetic_status_pill.configure_pill(
            f"● Подключено ({iface_id})", COLORS["success_soft"], COLORS["success_text"]
        )

        if public_key:
            pub_entry = self.entries["wg_server_public_key"]
            pub_entry.delete(0, "end")
            pub_entry.insert(0, public_key)
            # Persist automatically along with current fields
            self.config.save(self._collect_values())
            if self.on_config_saved:
                self.on_config_saved()

        msg = (
            f"Связь с роутером Keenetic установлена!\n\n"
            f"Найден интерфейс: {description} ({iface_id})\n"
            f"Публичный ключ: {public_key or 'не получен (заполните вручную)'}"
        )
        show_message_modal(self.winfo_toplevel(), "Keenetic подключён", msg, "success")

    def _on_test_error(self, err: str) -> None:
        self._testing = False
        self.test_btn.configure(state="normal", text="🔌 Проверить связь с Keenetic")
        self.keenetic_status_pill.configure_pill(
            "● Нет связи", COLORS["danger_soft"], COLORS["danger_text"]
        )
        show_message_modal(self.winfo_toplevel(), "Ошибка подключения к Keenetic", err, "error")
