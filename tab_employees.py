"""Tab 1: Employees management, Shadow RDP, password reset, and onboarding modal."""

from __future__ import annotations

import threading
from typing import Callable

import customtkinter as ctk

from config_manager import ConfigManager
from file_generator import generate_rdp_file, generate_wg_conf_file
from keenetic_api import KeeneticAPI, KeeneticError
from ui_components import (
    BaseModal,
    StatusPill,
    ToastManager,
    show_confirm_modal,
    show_message_modal,
)
from ui_theme import COLORS, FONTS
from wg_utils import generate_password, generate_wg_keypair
from windows_manager import (
    EmployeeInfo,
    WindowsSystemError,
    change_user_password,
    create_employee_user,
    get_local_users,
    logoff_session,
    open_folder,
    set_user_enabled,
    shadow_control,
    shadow_view,
    validate_username,
)


def _initials(username: str) -> str:
    parts = [p for p in username.replace("_", "-").split("-") if p]
    if len(parts) >= 2:
        return (parts[0][0] + parts[1][0]).upper()
    return username[:2].upper() if len(username) >= 2 else username.upper()


class ChangePasswordModal(BaseModal):
    """Modal for fast password change."""

    def __init__(
        self,
        parent,
        username: str,
        on_success: Callable[[str], None],
    ) -> None:
        super().__init__(parent, title=f"Смена пароля — {username}", width=440, height=275)
        self.username = username
        self.on_success = on_success
        self._busy = False

        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=14,
        )
        card.pack(fill="both", expand=True, padx=18, pady=18)

        ctk.CTkLabel(
            card,
            text=f"Новый пароль для «{username}»",
            font=FONTS["section_title"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", padx=20, pady=(18, 4))

        ctk.CTkLabel(
            card,
            text="Пароль применится сразу к локальной учётной записи Windows.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=20, pady=(0, 14))

        input_row = ctk.CTkFrame(card, fg_color="transparent")
        input_row.pack(fill="x", padx=20, pady=(0, 10))

        self.pass_entry = ctk.CTkEntry(
            input_row,
            placeholder_text="Введите новый пароль",
            show="•",
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
        )
        self.pass_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        ctk.CTkButton(
            input_row,
            text="Сгенерировать",
            width=124,
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=self._generate,
        ).pack(side="right")

        self.show_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            card,
            text="Показать пароль",
            variable=self.show_var,
            command=self._toggle_show,
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            border_color=COLORS["border_strong"],
            checkbox_width=18,
            checkbox_height=18,
        ).pack(anchor="w", padx=20, pady=(0, 18))

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(0, 18))

        self.save_btn = ctk.CTkButton(
            btn_row,
            text="Сохранить пароль",
            width=155,
            height=38,
            corner_radius=10,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=FONTS["body_bold"],
            command=self._submit,
        )
        self.save_btn.pack(side="right", padx=(10, 0))

        ctk.CTkButton(
            btn_row,
            text="Отмена",
            width=100,
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
            command=self.destroy,
        ).pack(side="right")

        self.pass_entry.focus_set()

    def _toggle_show(self) -> None:
        self.pass_entry.configure(show="" if self.show_var.get() else "•")

    def _generate(self) -> None:
        pwd = generate_password(12)
        self.pass_entry.delete(0, "end")
        self.pass_entry.insert(0, pwd)
        self.show_var.set(True)
        self._toggle_show()

    def _submit(self) -> None:
        if self._busy:
            return
        new_pwd = self.pass_entry.get().strip()
        if not new_pwd:
            show_message_modal(self, "Пустой пароль", "Введите или сгенерируйте новый пароль.", "warning")
            return

        self._busy = True
        self.save_btn.configure(state="disabled", text="Сохранение...")

        def worker() -> None:
            try:
                change_user_password(self.username, new_pwd)
                self.after(0, self._done)
            except Exception as exc:
                self.after(0, lambda: self._failed(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _done(self) -> None:
        self.destroy()
        self.on_success(self.username)

    def _failed(self, err: str) -> None:
        self._busy = False
        self.save_btn.configure(state="normal", text="Сохранить пароль")
        show_message_modal(self, "Ошибка смены пароля", err, "error")


class AddEmployeeModal(BaseModal):
    """Modal for creating a new employee (Windows user + .rdp + Keenetic WireGuard)."""

    def __init__(
        self,
        parent,
        config: ConfigManager,
        existing_usernames: list[str],
        on_created: Callable[[str], None],
    ) -> None:
        super().__init__(parent, title="Добавить сотрудника", width=520, height=510)
        self.config = config
        self.existing_usernames = existing_usernames
        self.on_created = on_created
        self._busy = False

        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=14,
        )
        card.pack(fill="both", expand=True, padx=18, pady=18)

        ctk.CTkLabel(
            card,
            text="Новый сотрудник",
            font=FONTS["section_title"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(18, 2))

        ctk.CTkLabel(
            card,
            text="Создаст учётную запись Windows, .rdp-файл и ключи WireGuard.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(0, 14))

        # Login
        ctk.CTkLabel(
            card,
            text="Логин (латиница, цифры, дефис)",
            font=FONTS["small_bold"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(0, 4))

        self.login_entry = ctk.CTkEntry(
            card,
            placeholder_text="Например: Diz-3 или Ceh-4",
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
        )
        self.login_entry.pack(fill="x", padx=22, pady=(0, 12))

        # Password
        ctk.CTkLabel(
            card,
            text="Пароль",
            font=FONTS["small_bold"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(0, 4))

        pass_row = ctk.CTkFrame(card, fg_color="transparent")
        pass_row.pack(fill="x", padx=22, pady=(0, 8))

        self.pass_entry = ctk.CTkEntry(
            pass_row,
            placeholder_text="Введите или сгенерируйте пароль",
            show="•",
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
        )
        self.pass_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        ctk.CTkButton(
            pass_row,
            text="Сгенерировать",
            width=126,
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=self._generate_password,
        ).pack(side="right")

        self.show_pass_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            card,
            text="Показать пароль",
            variable=self.show_pass_var,
            command=self._toggle_pass,
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            border_color=COLORS["border_strong"],
            checkbox_width=18,
            checkbox_height=18,
        ).pack(anchor="w", padx=22, pady=(0, 14))

        # Role
        ctk.CTkLabel(
            card,
            text="Роль доступа",
            font=FONTS["small_bold"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(0, 6))

        self.role_seg = ctk.CTkSegmentedButton(
            card,
            values=["Сотрудник", "Администратор"],
            height=36,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            selected_color=COLORS["accent"],
            selected_hover_color=COLORS["accent_hover"],
            unselected_color=COLORS["bg_input"],
            unselected_hover_color=COLORS["bg_elevated"],
            text_color=COLORS["text_primary"],
            font=FONTS["body_bold"],
        )
        self.role_seg.set("Сотрудник")
        self.role_seg.pack(fill="x", padx=22, pady=(0, 14))

        # WireGuard option
        self.wg_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            card,
            text="Создать ключи WireGuard на роутере (ПК + Телефон)",
            variable=self.wg_var,
            font=FONTS["body"],
            text_color=COLORS["text_primary"],
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            border_color=COLORS["border_strong"],
            checkbox_width=20,
            checkbox_height=20,
        ).pack(anchor="w", padx=22, pady=(0, 14))

        # Progress section
        self.status_lbl = ctk.CTkLabel(
            card,
            text="",
            font=FONTS["small"],
            text_color=COLORS["accent_text"],
            anchor="w",
        )
        self.status_lbl.pack(fill="x", padx=22, pady=(0, 4))

        self.progress = ctk.CTkProgressBar(
            card,
            height=8,
            corner_radius=4,
            fg_color=COLORS["bg_input"],
            progress_color=COLORS["accent"],
        )
        self.progress.set(0)
        self.progress.pack(fill="x", padx=22, pady=(0, 16))

        # Action buttons
        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=22, pady=(0, 18))

        self.create_btn = ctk.CTkButton(
            btn_row,
            text="Создать сотрудника",
            width=175,
            height=40,
            corner_radius=10,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=FONTS["body_bold"],
            command=self._start_create,
        )
        self.create_btn.pack(side="right", padx=(10, 0))

        self.cancel_btn = ctk.CTkButton(
            btn_row,
            text="Отмена",
            width=100,
            height=40,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
            command=self._safe_close,
        )
        self.cancel_btn.pack(side="right")

        self.login_entry.focus_set()

    def _on_escape(self) -> None:
        self._safe_close()

    def _safe_close(self) -> None:
        if not self._busy:
            self.destroy()

    def _toggle_pass(self) -> None:
        self.pass_entry.configure(show="" if self.show_pass_var.get() else "•")

    def _generate_password(self) -> None:
        pwd = generate_password(12)
        self.pass_entry.delete(0, "end")
        self.pass_entry.insert(0, pwd)
        self.show_pass_var.set(True)
        self._toggle_pass()

    def _set_step(self, text: str, value: float) -> None:
        self.after(0, lambda: (self.status_lbl.configure(text=text), self.progress.set(value)))

    def _start_create(self) -> None:
        if self._busy:
            return
        username = self.login_entry.get().strip()
        password = self.pass_entry.get().strip()
        is_admin_role = self.role_seg.get() == "Администратор"
        create_wg = bool(self.wg_var.get())

        val_err = validate_username(username, self.existing_usernames)
        if val_err:
            show_message_modal(self, "Проверьте логин", val_err, "warning")
            return
        if not password:
            show_message_modal(self, "Введите пароль", "Укажите или сгенерируйте пароль для сотрудника.", "warning")
            return

        cfg = self.config.all()
        if create_wg and not cfg.get("router_password"):
            show_message_modal(
                self,
                "Нет пароля роутера",
                "Для создания ключей WireGuard укажите пароль роутера Keenetic на вкладке «Настройки» "
                "(или снимите галочку WireGuard).",
                "warning",
            )
            return

        self._busy = True
        self.create_btn.configure(state="disabled", text="Создание...")
        self.cancel_btn.configure(state="disabled")

        def worker() -> None:
            warnings: list[str] = []
            try:
                # 1. Windows user + groups + C:\Shared permissions
                self._set_step("1/3 Создание учётной записи Windows и прав доступа...", 0.25)
                shared_folder = str(cfg.get("shared_folder") or r"C:\Shared")
                win_warnings = create_employee_user(
                    username=username,
                    password=password,
                    is_admin_role=is_admin_role,
                    shared_folder=shared_folder,
                )
                warnings.extend(win_warnings)

                # 2. Generate .rdp file
                self._set_step("2/3 Генерация файла подключения .rdp...", 0.50)
                emp_dir = self.config.get_employee_dir(username)
                server_ip = str(cfg.get("server_ip") or "192.168.1.110")
                generate_rdp_file(emp_dir, username, server_ip)

                # 3. WireGuard + Keenetic RCI API
                if create_wg:
                    self._set_step("3/3 Настройка WireGuard на роутере Keenetic...", 0.75)
                    api = KeeneticAPI(
                        ip=str(cfg.get("router_ip") or "192.168.1.1"),
                        login=str(cfg.get("router_login") or "admin"),
                        password=str(cfg.get("router_password") or ""),
                    )
                    iface_name = str(cfg.get("wg_interface_name") or "keenetic_server")
                    iface_info = api.test_connection(iface_name)

                    server_pub_key = (
                        str(cfg.get("wg_server_public_key") or "").strip()
                        or iface_info.public_key
                    )
                    if not server_pub_key:
                        raise KeeneticError(
                            "Не удалось получить публичный ключ сервера WireGuard. "
                            "Укажите его в «Настройках» или нажмите «Проверить связь с Keenetic»."
                        )
                    if not cfg.get("wg_server_public_key") and iface_info.public_key:
                        self.config.save({"wg_server_public_key": iface_info.public_key})

                    subnet_prefix = str(cfg.get("wg_subnet_prefix") or "10.8.0.")
                    free_ips = api.allocate_free_ips(
                        iface_info.interface_id, count=2, subnet_prefix=subnet_prefix
                    )

                    pc_keys = generate_wg_keypair()
                    phone_keys = generate_wg_keypair()

                    pc_label = f"{username}-PC"
                    phone_label = f"{username}-Phone"

                    api.add_peer(iface_info.interface_id, pc_keys.public_key, pc_label, free_ips[0], 25)
                    api.add_peer(iface_info.interface_id, phone_keys.public_key, phone_label, free_ips[1], 25)
                    api.save_configuration()

                    endpoint = str(cfg.get("wg_endpoint") or "greymebelarz.keenetic.pro:51820")
                    generate_wg_conf_file(
                        employee_dir=emp_dir,
                        filename_stem=pc_label,
                        client_private_key=pc_keys.private_key,
                        client_ip=free_ips[0],
                        server_public_key=server_pub_key,
                        endpoint=endpoint,
                        server_ip=server_ip,
                    )
                    generate_wg_conf_file(
                        employee_dir=emp_dir,
                        filename_stem=phone_label,
                        client_private_key=phone_keys.private_key,
                        client_ip=free_ips[1],
                        server_public_key=server_pub_key,
                        endpoint=endpoint,
                        server_ip=server_ip,
                    )

                self._set_step("Готово! Открытие папки с файлами...", 1.0)
                try:
                    open_folder(emp_dir, create_if_missing=True)
                except Exception:
                    pass

                self.after(0, lambda: self._finish_ok(username, warnings))
            except Exception as exc:
                self.after(0, lambda: self._finish_err(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _finish_ok(self, username: str, warnings: list[str]) -> None:
        parent = self.master
        self.destroy()
        self.on_created(username)
        if warnings:
            show_message_modal(
                parent,
                f"Сотрудник «{username}» создан",
                "Учётная запись и файлы созданы, но есть замечания:\n\n• " + "\n• ".join(warnings),
                "warning",
            )
        else:
            show_message_modal(
                parent,
                f"Сотрудник «{username}» создан",
                f"Пользователь успешно добавлен, файлы сохранены в папку Employees\\{username}.",
                "success",
            )

    def _finish_err(self, error_text: str) -> None:
        self._busy = False
        self.create_btn.configure(state="normal", text="Создать сотрудника")
        self.cancel_btn.configure(state="normal")
        self.status_lbl.configure(text="Произошла ошибка", text_color=COLORS["danger_text"])
        self.progress.set(0)
        show_message_modal(self, "Ошибка создания сотрудника", error_text, "error")


class EmployeeCard(ctk.CTkFrame):
    """Single employee row card with avatar, badges, status, and compact action buttons."""

    def __init__(
        self,
        master,
        emp: EmployeeInfo,
        on_view: Callable[[EmployeeInfo], None],
        on_control: Callable[[EmployeeInfo], None],
        on_kick: Callable[[EmployeeInfo], None],
        on_toggle_block: Callable[[EmployeeInfo], None],
        on_password: Callable[[EmployeeInfo], None],
        on_files: Callable[[EmployeeInfo], None],
    ) -> None:
        super().__init__(
            master,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=14,
        )
        self.emp = emp

        container = ctk.CTkFrame(self, fg_color="transparent")
        container.pack(fill="x", padx=16, pady=13)

        # Row 1: Avatar + Name + Role on left, Status pill on right
        top_row = ctk.CTkFrame(container, fg_color="transparent")
        top_row.pack(fill="x")

        left = ctk.CTkFrame(top_row, fg_color="transparent")
        left.pack(side="left")

        avatar_bg = (
            COLORS["success_soft"]
            if emp.is_online
            else (COLORS["danger_soft"] if not emp.enabled else COLORS["bg_elevated"])
        )
        avatar_fg = (
            COLORS["success_text"]
            if emp.is_online
            else (COLORS["danger_text"] if not emp.enabled else COLORS["text_primary"])
        )
        avatar = ctk.CTkLabel(
            left,
            text=_initials(emp.username),
            width=36,
            height=36,
            corner_radius=18,
            fg_color=avatar_bg,
            text_color=avatar_fg,
            font=FONTS["small_bold"],
        )
        avatar.pack(side="left", padx=(0, 12))

        display_name = f"{emp.username}  (Вы)" if emp.is_current_user else emp.username
        ctk.CTkLabel(
            left,
            text=display_name,
            font=FONTS["card_title"],
            text_color=COLORS["text_primary"] if emp.enabled else COLORS["text_muted"],
        ).pack(side="left", padx=(0, 10))

        # Role badge
        if emp.is_admin:
            StatusPill(
                left,
                text="Админ",
                fg_color=COLORS["indigo_soft"],
                text_color=COLORS["indigo_text"],
            ).pack(side="left")
        else:
            StatusPill(
                left,
                text="Сотрудник",
                fg_color=COLORS["offline_soft"],
                text_color=COLORS["offline_text"],
            ).pack(side="left")

        # Status badge on the right of Row 1
        if not emp.enabled:
            StatusPill(
                top_row,
                text="● Заблокирован",
                fg_color=COLORS["danger_soft"],
                text_color=COLORS["danger_text"],
            ).pack(side="right")
        elif emp.is_online:
            StatusPill(
                top_row,
                text=f"● Онлайн  ·  ID {emp.session_id}",
                fg_color=COLORS["success_soft"],
                text_color=COLORS["success_text"],
            ).pack(side="right")
        else:
            StatusPill(
                top_row,
                text="● Офлайн",
                fg_color=COLORS["offline_soft"],
                text_color=COLORS["offline_text"],
            ).pack(side="right")

        # Row 2: Action buttons bar (RDP session controls left, Account controls right)
        actions_row = ctk.CTkFrame(container, fg_color="transparent")
        actions_row.pack(fill="x", pady=(11, 0))

        rdp_group = ctk.CTkFrame(actions_row, fg_color="transparent")
        rdp_group.pack(side="left")

        acct_group = ctk.CTkFrame(actions_row, fg_color="transparent")
        acct_group.pack(side="right")

        btn_h = 33
        online_state = "normal" if emp.is_online else "disabled"

        # 1. Подсмотреть
        ctk.CTkButton(
            rdp_group,
            text="👁 Подсмотреть",
            width=120,
            height=btn_h,
            corner_radius=9,
            state=online_state,
            fg_color=COLORS["bg_elevated"] if emp.is_online else COLORS["bg_input"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"] if emp.is_online else COLORS["text_muted"],
            font=FONTS["small_bold"],
            command=lambda: on_view(emp),
        ).pack(side="left", padx=(0, 6))

        # 2. Помочь
        ctk.CTkButton(
            rdp_group,
            text="🖱 Помочь",
            width=98,
            height=btn_h,
            corner_radius=9,
            state=online_state,
            fg_color=COLORS["accent"] if emp.is_online else COLORS["bg_input"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF" if emp.is_online else COLORS["text_muted"],
            font=FONTS["small_bold"],
            command=lambda: on_control(emp),
        ).pack(side="left", padx=(0, 6))

        # 3. Выкинуть
        ctk.CTkButton(
            rdp_group,
            text="🔌 Выкинуть",
            width=102,
            height=btn_h,
            corner_radius=9,
            state=online_state,
            fg_color=COLORS["danger_soft"] if emp.is_online else COLORS["bg_input"],
            hover_color=COLORS["danger"],
            text_color=COLORS["danger_text"] if emp.is_online else COLORS["text_muted"],
            font=FONTS["small_bold"],
            command=lambda: on_kick(emp),
        ).pack(side="left")

        # 4. Блок / Разблок
        block_state = "disabled" if emp.is_current_user else "normal"
        if emp.enabled:
            block_text = "🔒 Блок"
            block_fg = COLORS["bg_elevated"] if not emp.is_current_user else COLORS["bg_input"]
            block_hover = COLORS["danger_hover"]
            block_txt_col = COLORS["text_primary"] if not emp.is_current_user else COLORS["text_muted"]
        else:
            block_text = "🔓 Разблок"
            block_fg = COLORS["success_soft"]
            block_hover = COLORS["success_hover"]
            block_txt_col = COLORS["success_text"]

        ctk.CTkButton(
            acct_group,
            text=block_text,
            width=96,
            height=btn_h,
            corner_radius=9,
            state=block_state,
            fg_color=block_fg,
            hover_color=block_hover,
            text_color=block_txt_col,
            font=FONTS["small_bold"],
            command=lambda: on_toggle_block(emp),
        ).pack(side="left", padx=(0, 6))

        # 5. Пароль
        ctk.CTkButton(
            acct_group,
            text="🔑 Пароль",
            width=92,
            height=btn_h,
            corner_radius=9,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=lambda: on_password(emp),
        ).pack(side="left", padx=(0, 6))

        # 6. Файлы
        ctk.CTkButton(
            acct_group,
            text="📁 Файлы",
            width=88,
            height=btn_h,
            corner_radius=9,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=lambda: on_files(emp),
        ).pack(side="left")


class EmployeesTab(ctk.CTkFrame):
    """Main tab: Employees list & quick RDP/access controls."""

    def __init__(self, master, config: ConfigManager, toast: ToastManager) -> None:
        super().__init__(master, fg_color="transparent")
        self.config = config
        self.toast = toast
        self._employees: list[EmployeeInfo] = []
        self._loading = False

        # Top header bar
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=28, pady=(24, 14))

        title_block = ctk.CTkFrame(header, fg_color="transparent")
        title_block.pack(side="left")

        ctk.CTkLabel(
            title_block,
            text="Сотрудники",
            font=FONTS["page_title"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        self.summary_lbl = ctk.CTkLabel(
            title_block,
            text="Загрузка списка пользователей...",
            font=FONTS["page_sub"],
            text_color=COLORS["text_secondary"],
        )
        self.summary_lbl.pack(anchor="w", pady=(2, 0))

        # Right controls: Refresh + Add Employee
        controls = ctk.CTkFrame(header, fg_color="transparent")
        controls.pack(side="right", anchor="center")

        self.refresh_btn = ctk.CTkButton(
            controls,
            text="↻ Обновить",
            width=116,
            height=40,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text_primary"],
            font=FONTS["body_bold"],
            command=self.refresh_users,
        )
        self.refresh_btn.pack(side="left", padx=(0, 10))

        self.add_btn = ctk.CTkButton(
            controls,
            text="+ Добавить сотрудника",
            width=205,
            height=40,
            corner_radius=10,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            font=FONTS["body_bold"],
            command=self._open_add_modal,
        )
        self.add_btn.pack(side="left")

        # Subtle search / filter bar
        filter_bar = ctk.CTkFrame(self, fg_color="transparent")
        filter_bar.pack(fill="x", padx=28, pady=(0, 12))

        self.search_entry = ctk.CTkEntry(
            filter_bar,
            placeholder_text="Поиск по логину...",
            width=280,
            height=34,
            corner_radius=9,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=FONTS["small"],
        )
        self.search_entry.pack(side="left")
        self.search_entry.bind("<KeyRelease>", lambda _e: self._render_cards())

        # Scrollable cards list
        self.scroll = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color=COLORS["bg_elevated"],
            scrollbar_button_hover_color=COLORS["border_strong"],
        )
        self.scroll.pack(fill="both", expand=True, padx=22, pady=(0, 16))

        self.refresh_users()

    def refresh_users(self) -> None:
        if self._loading:
            return
        self._loading = True
        self.refresh_btn.configure(state="disabled", text="Обновление...")

        def worker() -> None:
            try:
                users = get_local_users()
                self.after(0, lambda: self._on_users_loaded(users))
            except Exception as exc:
                self.after(0, lambda: self._on_users_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_users_loaded(self, users: list[EmployeeInfo]) -> None:
        self._loading = False
        self.refresh_btn.configure(state="normal", text="↻ Обновить")
        self._employees = users

        total = len(users)
        online = sum(1 for u in users if u.is_online)
        blocked = sum(1 for u in users if not u.enabled)
        self.summary_lbl.configure(
            text=f"Всего: {total}  ·  Онлайн: {online}  ·  Заблокировано: {blocked}"
        )
        self._render_cards()

    def _on_users_error(self, err: str) -> None:
        self._loading = False
        self.refresh_btn.configure(state="normal", text="↻ Обновить")
        self.summary_lbl.configure(text="Не удалось загрузить пользователей")
        show_message_modal(self.winfo_toplevel(), "Ошибка загрузки списка", err, "error")

    def _render_cards(self) -> None:
        for child in self.scroll.winfo_children():
            child.destroy()

        query = self.search_entry.get().strip().lower()
        filtered = [
            e for e in self._employees if not query or query in e.username.lower()
        ]

        if not filtered:
            empty = ctk.CTkFrame(
                self.scroll,
                fg_color=COLORS["bg_card"],
                border_color=COLORS["border"],
                border_width=1,
                corner_radius=14,
            )
            empty.pack(fill="x", padx=6, pady=12)
            ctk.CTkLabel(
                empty,
                text="Пользователи не найдены" if query else "Список сотрудников пуст",
                font=FONTS["body"],
                text_color=COLORS["text_secondary"],
            ).pack(pady=32)
            return

        for emp in filtered:
            card = EmployeeCard(
                self.scroll,
                emp=emp,
                on_view=self._handle_view,
                on_control=self._handle_control,
                on_kick=self._handle_kick,
                on_toggle_block=self._handle_toggle_block,
                on_password=self._handle_password,
                on_files=self._handle_files,
            )
            card.pack(fill="x", padx=6, pady=5)

    def _open_add_modal(self) -> None:
        existing = [e.username for e in self._employees]
        AddEmployeeModal(
            self.winfo_toplevel(),
            config=self.config,
            existing_usernames=existing,
            on_created=lambda _u: self.refresh_users(),
        )

    def _handle_view(self, emp: EmployeeInfo) -> None:
        if emp.session_id is None:
            return
        try:
            shadow_view(emp.session_id)
            self.toast.show(f"Открыт просмотр экрана {emp.username} (ID {emp.session_id})", "info")
        except Exception as exc:
            show_message_modal(self.winfo_toplevel(), "Ошибка Shadow RDP", str(exc), "error")

    def _handle_control(self, emp: EmployeeInfo) -> None:
        if emp.session_id is None:
            return
        try:
            shadow_control(emp.session_id)
            self.toast.show(f"Подключение с управлением к {emp.username} (ID {emp.session_id})", "info")
        except Exception as exc:
            show_message_modal(self.winfo_toplevel(), "Ошибка Shadow RDP", str(exc), "error")

    def _handle_kick(self, emp: EmployeeInfo) -> None:
        if emp.session_id is None:
            return

        def do_kick() -> None:
            def worker() -> None:
                try:
                    logoff_session(emp.session_id)  # type: ignore[arg-type]
                    self.after(
                        0,
                        lambda: (
                            self.toast.show(f"Сессия {emp.username} завершена", "success"),
                            self.refresh_users(),
                        ),
                    )
                except Exception as exc:
                    self.after(
                        0,
                        lambda: show_message_modal(
                            self.winfo_toplevel(), "Ошибка завершения сессии", str(exc), "error"
                        ),
                    )

            threading.Thread(target=worker, daemon=True).start()

        show_confirm_modal(
            self.winfo_toplevel(),
            title="Завершить сессию?",
            message=f"Принудительно отключить пользователя «{emp.username}» (сессия ID {emp.session_id})?\n"
            "Несохранённые данные в открытых программах могут быть потеряны.",
            confirm_text="Выкинуть",
            danger=True,
            on_confirm=do_kick,
        )

    def _handle_toggle_block(self, emp: EmployeeInfo) -> None:
        if emp.is_current_user:
            show_message_modal(
                self.winfo_toplevel(),
                "Действие запрещено",
                f"Нельзя заблокировать текущего пользователя ({emp.username}), из-под которого запущена программа.",
                "warning",
            )
            return

        if emp.enabled:
            def do_block() -> None:
                self.toast.show(f"Блокировка {emp.username}...", "info")

                def worker() -> None:
                    notes: list[str] = []
                    try:
                        # 1. Terminate active RDP session if online
                        if emp.is_online and emp.session_id is not None:
                            try:
                                logoff_session(emp.session_id)
                            except WindowsSystemError as exc:
                                notes.append(f"Не удалось завершить сессию: {exc}")

                        # 2. Disable local Windows user
                        set_user_enabled(emp.username, False)

                        # 3. Remove WireGuard peers on Keenetic router
                        cfg = self.config.all()
                        if cfg.get("router_password"):
                            try:
                                api = KeeneticAPI(
                                    ip=str(cfg.get("router_ip") or "192.168.1.1"),
                                    login=str(cfg.get("router_login") or "admin"),
                                    password=str(cfg.get("router_password") or ""),
                                )
                                iface = api.test_connection(
                                    str(cfg.get("wg_interface_name") or "keenetic_server")
                                )
                                removed = api.remove_user_peers(iface.interface_id, emp.username)
                                if removed > 0:
                                    notes.append(f"Удалено пиров WireGuard на роутере: {removed}.")
                            except KeeneticError as k_err:
                                notes.append(f"Учётка отключена, но роутер недоступен: {k_err}")
                        else:
                            notes.append("Пароль роутера не задан — пиры WireGuard не проверялись.")

                        def on_done() -> None:
                            self.refresh_users()
                            if notes:
                                self.toast.show(f"«{emp.username}» заблокирован. " + " ".join(notes), "warning", 5200)
                            else:
                                self.toast.show(f"Пользователь «{emp.username}» заблокирован", "success")

                        self.after(0, on_done)
                    except Exception as exc:
                        self.after(
                            0,
                            lambda: show_message_modal(
                                self.winfo_toplevel(), "Ошибка блокировки", str(exc), "error"
                            ),
                        )

                threading.Thread(target=worker, daemon=True).start()

            show_confirm_modal(
                self.winfo_toplevel(),
                title=f"Заблокировать «{emp.username}»?",
                message="Учётная запись Windows будет отключена, активная RDP-сессия завершена, "
                "а ключи WireGuard сотрудника будут удалены с роутера Keenetic.",
                confirm_text="Заблокировать",
                danger=True,
                on_confirm=do_block,
            )
        else:
            def do_unblock() -> None:
                def worker() -> None:
                    try:
                        set_user_enabled(emp.username, True)
                        self.after(
                            0,
                            lambda: (
                                self.toast.show(f"Пользователь «{emp.username}» разблокирован", "success"),
                                self.refresh_users(),
                            ),
                        )
                    except Exception as exc:
                        self.after(
                            0,
                            lambda: show_message_modal(
                                self.winfo_toplevel(), "Ошибка разблокировки", str(exc), "error"
                            ),
                        )

                threading.Thread(target=worker, daemon=True).start()

            show_confirm_modal(
                self.winfo_toplevel(),
                title=f"Разблокировать «{emp.username}»?",
                message=f"Включить учётную запись Windows для «{emp.username}»?",
                confirm_text="Разблокировать",
                danger=False,
                on_confirm=do_unblock,
            )

    def _handle_password(self, emp: EmployeeInfo) -> None:
        ChangePasswordModal(
            self.winfo_toplevel(),
            username=emp.username,
            on_success=lambda u: self.toast.show(f"Пароль для «{u}» успешно изменён", "success"),
        )

    def _handle_files(self, emp: EmployeeInfo) -> None:
        emp_dir = self.config.get_employee_dir(emp.username)
        try:
            open_folder(emp_dir, create_if_missing=True)
        except Exception as exc:
            show_message_modal(self.winfo_toplevel(), "Не удалось открыть папку", str(exc), "error")
