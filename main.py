"""ServerPanel — Пульт управления сервером и рабочими столами."""

from __future__ import annotations

import ctypes
import os
import sys
import threading

import customtkinter as ctk
from PIL import Image

from config_manager import ConfigManager, get_data_dir, get_resource_path
from personal_disk_manager import inspect_personal_disk_status
from tab_employees import EmployeesTab
from tab_server import ServerTab
from tab_settings import SettingsTab
from tab_yandex_disk import YandexDiskTab
from ui_components import BaseModal, StatusPill, ToastManager, show_message_modal
from ui_theme import COLORS, FONTS, apply_dark_titlebar
from updater import (
    ReleaseInfo,
    check_for_update,
    cleanup_leftover_update_files,
    download_and_prepare_update,
    launch_updater_and_replace,
)
from version import APP_NAME, APP_VERSION
from windows_manager import get_current_username, is_admin


class UpdateModal(BaseModal):
    """Modal showing changelog and live download progress for a new ServerPanel release."""

    def __init__(self, parent: ServerPanelApp, release: ReleaseInfo) -> None:
        super().__init__(parent, title=f"Обновление {APP_NAME} {release.version}", width=500, height=400)
        self.app = parent
        self.release = release
        self._downloading = False

        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=14,
        )
        card.pack(fill="both", expand=True, padx=18, pady=18)

        head = ctk.CTkFrame(card, fg_color="transparent")
        head.pack(fill="x", padx=20, pady=(18, 8))

        ctk.CTkLabel(
            head,
            text="Доступно обновление",
            font=FONTS["section_title"],
            text_color=COLORS["text_primary"],
        ).pack(side="left")

        StatusPill(
            head,
            text=f"{APP_VERSION}  →  {release.version}",
            fg_color=COLORS["success_soft"],
            text_color=COLORS["success_text"],
        ).pack(side="right")

        ctk.CTkLabel(
            card,
            text="Что нового в этой версии:",
            font=FONTS["small_bold"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=20, pady=(4, 6))

        changelog_box = ctk.CTkTextbox(
            card,
            height=150,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            border_width=1,
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
            wrap="word",
        )
        changelog_box.insert("1.0", release.changelog)
        changelog_box.configure(state="disabled")
        changelog_box.pack(fill="both", expand=True, padx=20, pady=(0, 12))

        self.status_lbl = ctk.CTkLabel(
            card,
            text=f"Настройки и файлы сотрудников хранятся в {get_data_dir()} и сохранятся.",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
            anchor="w",
        )
        self.status_lbl.pack(fill="x", padx=20, pady=(0, 5))

        self.progress = ctk.CTkProgressBar(
            card,
            height=7,
            corner_radius=4,
            fg_color=COLORS["bg_input"],
            progress_color=COLORS["success"],
        )
        self.progress.set(0)
        self.progress.pack(fill="x", padx=20, pady=(0, 14))

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(0, 18))

        self.update_btn = ctk.CTkButton(
            btn_row,
            text="⬇ Обновить сейчас",
            width=175,
            height=38,
            corner_radius=10,
            fg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            text_color="#FFFFFF",
            font=FONTS["body_bold"],
            command=self._start_update,
        )
        self.update_btn.pack(side="right", padx=(10, 0))

        self.later_btn = ctk.CTkButton(
            btn_row,
            text="Позже",
            width=96,
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
            command=self._safe_close,
        )
        self.later_btn.pack(side="right")

    def _on_escape(self) -> None:
        self._safe_close()

    def _safe_close(self) -> None:
        if not self._downloading:
            self.destroy()

    def _start_update(self) -> None:
        if self._downloading:
            return
        self._downloading = True
        self.update_btn.configure(state="disabled", text="Скачивание...")
        self.later_btn.configure(state="disabled")
        self.status_lbl.configure(text="Подключение к GitHub...", text_color=COLORS["accent_text"])

        def on_progress(frac: float, text: str) -> None:
            self.after(
                0,
                lambda: (
                    self.progress.set(frac),
                    self.status_lbl.configure(text=text),
                ),
            )

        def worker() -> None:
            try:
                staging = download_and_prepare_update(self.release, on_progress=on_progress)
                self.after(0, lambda: self._finish_and_restart(staging))
            except Exception as exc:
                self.after(0, lambda: self._on_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _finish_and_restart(self, staging_path) -> None:
        self.status_lbl.configure(
            text="Запуск обновления и перезагрузка программы...",
            text_color=COLORS["success_text"],
        )
        self.progress.set(1.0)
        try:
            launch_updater_and_replace(staging_path)
            self.after(200, self._exit_for_update)
        except Exception as exc:
            self._on_error(str(exc))

    def _exit_for_update(self) -> None:
        try:
            _release_single_instance_mutex()
            self.app._on_close()
        finally:
            os._exit(0)

    def _on_error(self, err: str) -> None:
        self._downloading = False
        self.update_btn.configure(state="normal", text="⬇ Обновить сейчас")
        self.later_btn.configure(state="normal")
        self.status_lbl.configure(text="Ошибка обновления", text_color=COLORS["danger_text"])
        self.progress.set(0)
        show_message_modal(self, "Не удалось обновить", err, "error")


class ServerPanelApp(ctk.CTk):
    """Main application window with modern dark left sidebar and 3 tabs."""

    def __init__(self) -> None:
        super().__init__()

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title(f"{APP_NAME} {APP_VERSION} — Пульт управления сервером")
        self.configure(fg_color=COLORS["bg_root"])
        self.minsize(960, 580)

        # Compute comfortable window size respecting Windows DPI scaling
        try:
            scale = float(self._get_window_scaling())
        except Exception:
            scale = 1.0
        avail_w = int(self.winfo_screenwidth() / scale)
        avail_h = int(self.winfo_screenheight() / scale)
        win_w = min(1160, max(960, avail_w - 80))
        win_h = min(680, max(580, avail_h - 100))
        pos_x = max(10, (avail_w - win_w) // 2)
        pos_y = max(10, (avail_h - win_h) // 2 - 16)
        self.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")

        # Set window icon and Windows 11 dark titlebar
        icon_path = get_resource_path("assets/icon.ico")
        if icon_path.exists():
            try:
                self.iconbitmap(str(icon_path))
            except Exception:
                pass
        self.after(20, lambda: apply_dark_titlebar(self))

        self.config_manager = ConfigManager()
        self.toast = ToastManager(self)

        # Main 2-column layout: Sidebar | Content
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_content()

        self.select_tab("employees")
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # Clean up any leftover update file from previous versions & check GitHub Releases
        cleanup_leftover_update_files()
        self._available_release: ReleaseInfo | None = None
        self.after(1500, self._check_updates_async)

        # Optional startup integrity check for Boss-Y access on Personal Yandex Disk
        if self.config_manager.get("personal_disk_check_on_startup", True):
            self.after(2200, self._check_personal_disk_integrity_async)

    def _build_sidebar(self) -> None:
        self.sidebar = ctk.CTkFrame(
            self,
            width=242,
            corner_radius=0,
            fg_color=COLORS["bg_sidebar"],
            border_width=0,
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        # Subtle vertical divider on the right edge of sidebar
        divider = ctk.CTkFrame(self.sidebar, width=1, fg_color=COLORS["border"])
        divider.place(relx=1.0, rely=0.0, relheight=1.0, anchor="ne")

        # Brand header
        brand_frame = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand_frame.pack(fill="x", padx=20, pady=(24, 24))

        logo_path = get_resource_path("assets/logo.png")
        if logo_path.exists():
            try:
                img = Image.open(logo_path)
                self._logo_img = ctk.CTkImage(light_image=img, dark_image=img, size=(38, 38))
                ctk.CTkLabel(brand_frame, image=self._logo_img, text="").pack(
                    side="left", padx=(0, 12)
                )
            except Exception:
                pass

        brand_text = ctk.CTkFrame(brand_frame, fg_color="transparent")
        brand_text.pack(side="left")

        ctk.CTkLabel(
            brand_text,
            text="ServerPanel",
            font=FONTS["brand"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        ctk.CTkLabel(
            brand_text,
            text=f"Пульт управления · {APP_VERSION}",
            font=FONTS["brand_sub"],
            text_color=COLORS["text_muted"],
        ).pack(anchor="w")

        # Navigation items
        nav_container = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        nav_container.pack(fill="x", padx=14)

        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        self._nav_indicators: dict[str, ctk.CTkFrame] = {}

        nav_items = [
            ("employees", "👥   Сотрудники"),
            ("yandex_disk", "☁   Яндекс Диск"),
            ("server", "🖥   Сервер"),
            ("settings", "⚙   Настройки"),
        ]

        for key, label in nav_items:
            row = ctk.CTkFrame(nav_container, fg_color="transparent")
            row.pack(fill="x", pady=4)

            indicator = ctk.CTkFrame(
                row,
                width=4,
                height=24,
                corner_radius=2,
                fg_color="transparent",
            )
            indicator.place(x=0, rely=0.5, anchor="w")

            btn = ctk.CTkButton(
                row,
                text=label,
                anchor="w",
                height=44,
                corner_radius=10,
                fg_color="transparent",
                hover_color=COLORS["bg_card_hover"],
                text_color=COLORS["text_secondary"],
                font=FONTS["nav"],
                command=lambda k=key: self.select_tab(k),
            )
            btn.pack(fill="x", padx=(8, 0))

            self._nav_buttons[key] = btn
            self._nav_indicators[key] = indicator

        # Bottom session / status card
        footer = ctk.CTkFrame(
            self.sidebar,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=12,
        )
        footer.pack(side="bottom", fill="x", padx=16, pady=18)

        # Hidden update button (shown automatically when a newer GitHub Release exists)
        self.update_sidebar_btn = ctk.CTkButton(
            self.sidebar,
            text="⬆ Обновить",
            height=40,
            corner_radius=10,
            fg_color=COLORS["success_soft"],
            hover_color=COLORS["success"],
            border_color=COLORS["success"],
            border_width=1,
            text_color=COLORS["success_text"],
            font=FONTS["small_bold"],
            command=self._open_update_modal,
        )

        cur_user = get_current_username()
        ctk.CTkLabel(
            footer,
            text=f"Пользователь: {cur_user}",
            font=FONTS["small_bold"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", padx=14, pady=(12, 4))

        self.footer_ip_lbl = ctk.CTkLabel(
            footer,
            text=f"Сервер: {self.config_manager.get('server_ip', '192.168.1.110')}",
            font=FONTS["mono"],
            text_color=COLORS["text_muted"],
            anchor="w",
        )
        self.footer_ip_lbl.pack(fill="x", padx=14, pady=(0, 8))

        admin_ok = is_admin()
        StatusPill(
            footer,
            text="✓ Права администратора" if admin_ok else "⚠ Без прав админа",
            fg_color=COLORS["success_soft"] if admin_ok else COLORS["warning_soft"],
            text_color=COLORS["success_text"] if admin_ok else COLORS["warning_text"],
        ).pack(anchor="w", padx=14, pady=(0, 12))

    def _build_content(self) -> None:
        self.content = ctk.CTkFrame(self, fg_color=COLORS["bg_root"], corner_radius=0)
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)

        self.tabs: dict[str, ctk.CTkFrame] = {
            "employees": EmployeesTab(self.content, self.config_manager, self.toast),
            "yandex_disk": YandexDiskTab(self.content, self.config_manager, self.toast),
            "server": ServerTab(self.content, self.config_manager, self.toast),
            "settings": SettingsTab(
                self.content,
                self.config_manager,
                self.toast,
                on_config_saved=self._refresh_footer,
            ),
        }

        for frame in self.tabs.values():
            frame.grid(row=0, column=0, sticky="nsew")

    def _refresh_footer(self) -> None:
        ip = self.config_manager.get("server_ip", "192.168.1.110")
        self.footer_ip_lbl.configure(text=f"Сервер: {ip}")
        yd_tab = self.tabs.get("yandex_disk")
        if isinstance(yd_tab, YandexDiskTab):
            yd_tab.on_config_updated()

    def select_tab(self, tab_key: str) -> None:
        for key, btn in self._nav_buttons.items():
            active = key == tab_key
            btn.configure(
                fg_color=COLORS["bg_card_hover"] if active else "transparent",
                text_color=COLORS["text_primary"] if active else COLORS["text_secondary"],
            )
            self._nav_indicators[key].configure(
                fg_color=COLORS["accent"] if active else "transparent"
            )

        self.tabs[tab_key].tkraise()

    def _check_personal_disk_integrity_async(self) -> None:
        personal_dir = str(
            self.config_manager.get("personal_disk_path") or r"C:\Yandex.Disk-Personal"
        )

        def worker() -> None:
            try:
                st = inspect_personal_disk_status(personal_dir)
                if st.folder_exists and (not st.acl_valid or not st.boss_y_full):
                    self.after(0, lambda: self._on_personal_disk_warning(st))
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _on_personal_disk_warning(self, st) -> None:
        yd_tab = self.tabs.get("yandex_disk")
        if isinstance(yd_tab, YandexDiskTab):
            yd_tab.update_personal_disk_status(st)
        self.toast.show(
            "⚠ Внимание: нарушены права на личный Яндекс Диск (Boss-Y / изоляция). "
            "Откройте вкладку «Яндекс Диск» и нажмите «Применить права».",
            "warning",
            7000,
        )

    def _check_updates_async(self) -> None:
        def worker() -> None:
            try:
                release = check_for_update()
                if release is not None:
                    self.after(0, lambda: self._on_update_found(release))
            except Exception:
                # Never bother the user if offline or GitHub is temporarily unreachable
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _on_update_found(self, release: ReleaseInfo) -> None:
        self._available_release = release
        self.update_sidebar_btn.configure(text=f"⬆ Обновление {release.version}")
        self.update_sidebar_btn.pack(side="bottom", fill="x", padx=16, pady=(0, 10))
        self.toast.show(
            f"Доступно обновление {release.version}! Нажмите кнопку в меню слева.",
            "success",
            5500,
        )

    def _open_update_modal(self) -> None:
        if self._available_release is not None:
            UpdateModal(self, self._available_release)

    def _on_close(self) -> None:
        server_tab = self.tabs.get("server")
        if isinstance(server_tab, ServerTab):
            server_tab.stop()
        _release_single_instance_mutex()
        self.destroy()


_MUTEX_HANDLE: int | None = None
_ERROR_ALREADY_EXISTS = 183


def _acquire_single_instance_mutex() -> bool:
    """
    Acquire a system-wide Windows Named Mutex to prevent launching two parallel copies.
    Returns True if this is the first instance, False if another copy is already running.
    """
    global _MUTEX_HANDLE
    if sys.platform != "win32":
        return True

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool

    for mutex_name in (
        "Global\\ServerPanel_SingleInstance_GreyMebel",
        "Local\\ServerPanel_SingleInstance_GreyMebel",
    ):
        ctypes.set_last_error(0)
        handle = kernel32.CreateMutexW(None, False, mutex_name)
        err = ctypes.get_last_error()
        if handle:
            if err == _ERROR_ALREADY_EXISTS:
                kernel32.CloseHandle(handle)
                return False
            _MUTEX_HANDLE = handle
            return True
    return True


def _release_single_instance_mutex() -> None:
    global _MUTEX_HANDLE
    if _MUTEX_HANDLE and sys.platform == "win32":
        try:
            ctypes.windll.kernel32.CloseHandle(_MUTEX_HANDLE)
        except Exception:
            pass
        _MUTEX_HANDLE = None


def _focus_existing_window() -> None:
    """Bring an already-running ServerPanel window to the foreground."""
    if sys.platform != "win32":
        return
    try:
        user32 = ctypes.windll.user32
        EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def callback(hwnd, _lparam):
            length = user32.GetWindowTextLengthW(hwnd)
            if length > 0:
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                if buf.value.startswith(f"{APP_NAME} "):
                    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                    user32.SetForegroundWindow(hwnd)
                    return False
            return True

        user32.EnumWindows(EnumWindowsProc(callback), 0)
    except Exception:
        pass


def main() -> None:
    if not _acquire_single_instance_mutex():
        _focus_existing_window()
        sys.exit(0)

    app = ServerPanelApp()
    app.mainloop()


if __name__ == "__main__":
    main()
