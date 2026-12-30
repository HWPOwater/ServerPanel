"""Tab 1: Employees management, universal folder/drive whitelist, cloning, and WG/RDP export."""

from __future__ import annotations

import threading
from tkinter import filedialog
from typing import Callable

import customtkinter as ctk

from access_rules_manager import (
    LEVEL_FULL,
    LEVEL_READ,
    AccessRule,
    apply_base_server_isolation,
    apply_user_whitelist,
    clone_user_access,
    export_all_employees_access,
    export_employee_access,
    get_user_access_rules,
    load_all_access_rules,
)
from config_manager import ConfigManager
from file_generator import generate_rdp_file, generate_wg_conf_file
from keenetic_api import KeeneticAPI, KeeneticError
from ui_components import (
    BaseModal,
    StatusPill,
    ToastManager,
    show_confirm_modal,
    show_export_done_modal,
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


def _plural_folders(n: int) -> str:
    if n % 10 == 1 and n % 100 != 11:
        return f"{n} папка"
    if 2 <= n % 10 <= 4 and not (12 <= n % 100 <= 14):
        return f"{n} папки"
    return f"{n} папок"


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


class CloneAccessModal(BaseModal):
    """Modal to pick a donor employee and clone their entire whitelist + shortcuts."""

    def __init__(
        self,
        parent,
        target_username: str,
        donors: list[tuple[str, int]],
        on_select_donor: Callable[[str], None],
    ) -> None:
        super().__init__(parent, title=f"Скопировать права для {target_username}", width=460, height=295)
        self.on_select_donor = on_select_donor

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
            text=f"Скопировать права у сотрудника",
            font=FONTS["section_title"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", padx=20, pady=(18, 4))

        ctk.CTkLabel(
            card,
            text=f"Текущие правила доступа для «{target_username}» будут полностью заменены "
            "списком папок, прав и ярлыков выбранного сотрудника.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            wraplength=390,
            justify="left",
            anchor="w",
        ).pack(fill="x", padx=20, pady=(0, 14))

        self._label_to_user: dict[str, str] = {}
        options: list[str] = []
        for uname, count in donors:
            label = f"{uname}  ({_plural_folders(count)})"
            self._label_to_user[label] = uname
            options.append(label)

        self.donor_menu = ctk.CTkOptionMenu(
            card,
            values=options if options else ["Нет других сотрудников"],
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["bg_elevated"],
            button_hover_color=COLORS["bg_elevated_hover"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_card_hover"],
            dropdown_text_color=COLORS["text_primary"],
            text_color=COLORS["text_primary"],
            font=FONTS["body_bold"],
        )
        if options:
            self.donor_menu.set(options[0])
        self.donor_menu.pack(fill="x", padx=20, pady=(0, 18))

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(0, 18))

        ctk.CTkButton(
            btn_row,
            text="Скопировать и применить",
            width=195,
            height=38,
            corner_radius=10,
            state="normal" if options else "disabled",
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=FONTS["body_bold"],
            command=self._confirm,
        ).pack(side="right", padx=(10, 0))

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

    def _confirm(self) -> None:
        donor = self._label_to_user.get(self.donor_menu.get())
        if donor:
            self.destroy()
            self.on_select_donor(donor)


class EmployeeAccessModal(BaseModal):
    """Universal whitelist editor for ANY folder or drive on ANY Windows volume + Clone button."""

    def __init__(
        self,
        parent,
        username: str,
        config: ConfigManager,
        all_employees: list[EmployeeInfo],
        on_saved: Callable[[], None],
    ) -> None:
        super().__init__(parent, title=f"Доступ к папкам и дискам — {username}", width=760, height=580)
        self.username = username
        self.config = config
        self.all_employees = all_employees
        self.on_saved = on_saved
        self._busy = False
        self._rules: list[AccessRule] = get_user_access_rules(username)

        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=14,
        )
        card.pack(fill="both", expand=True, padx=16, pady=16)

        # Header
        head = ctk.CTkFrame(card, fg_color="transparent")
        head.pack(fill="x", padx=20, pady=(16, 6))

        ctk.CTkLabel(
            head,
            text=f"Доступ к папкам и дискам — {username}",
            font=FONTS["section_title"],
            text_color=COLORS["text_primary"],
        ).pack(side="left")

        ctk.CTkLabel(
            card,
            text="По умолчанию закрыты все диски и папки данных. Добавляйте нужные папки на любых дисках (C:, D:, E:, F:).",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=20, pady=(0, 12))

        # Action toolbar
        bar = ctk.CTkFrame(card, fg_color="transparent")
        bar.pack(fill="x", padx=20, pady=(0, 10))

        self.add_folder_btn = ctk.CTkButton(
            bar,
            text="+ Добавить папку / диск",
            width=190,
            height=36,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            font=FONTS["small_bold"],
            command=self._add_folder,
        )
        self.add_folder_btn.pack(side="left", padx=(0, 8))

        self.clone_btn = ctk.CTkButton(
            bar,
            text="📋 Скопировать права у...",
            width=195,
            height=36,
            corner_radius=9,
            fg_color=COLORS["indigo_soft"],
            hover_color=COLORS["accent"],
            border_color=COLORS["indigo_text"],
            border_width=1,
            text_color=COLORS["indigo_text"],
            font=FONTS["small_bold"],
            command=self._open_clone_modal,
        )
        self.clone_btn.pack(side="left")

        # Scrollable whitelist rows
        self.scroll = ctk.CTkScrollableFrame(
            card,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
            scrollbar_button_color=COLORS["bg_elevated"],
            scrollbar_button_hover_color=COLORS["border_strong"],
        )
        self.scroll.pack(fill="both", expand=True, padx=20, pady=(0, 12))

        # Status + Progress
        self.status_lbl = ctk.CTkLabel(
            card,
            text=f"Выдано папок: {len(self._rules)}",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        )
        self.status_lbl.pack(fill="x", padx=20, pady=(0, 4))

        self.progress = ctk.CTkProgressBar(
            card,
            height=6,
            corner_radius=3,
            fg_color=COLORS["bg_input"],
            progress_color=COLORS["accent"],
        )
        self.progress.set(0)
        self.progress.pack(fill="x", padx=20, pady=(0, 14))

        # Footer buttons
        footer = ctk.CTkFrame(card, fg_color="transparent")
        footer.pack(fill="x", padx=20, pady=(0, 16))

        self.save_btn = ctk.CTkButton(
            footer,
            text="✓ Применить права",
            width=170,
            height=38,
            corner_radius=10,
            fg_color=COLORS["success"],
            hover_color=COLORS["success_hover"],
            text_color="#FFFFFF",
            font=FONTS["body_bold"],
            command=self._apply_rules,
        )
        self.save_btn.pack(side="right", padx=(10, 0))

        self.close_btn = ctk.CTkButton(
            footer,
            text="Закрыть",
            width=100,
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
            command=self._safe_close,
        )
        self.close_btn.pack(side="right")

        self._render_rows()

    def _on_escape(self) -> None:
        self._safe_close()

    def _safe_close(self) -> None:
        if not self._busy:
            self.destroy()

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        st = "disabled" if busy else "normal"
        self.add_folder_btn.configure(state=st)
        self.clone_btn.configure(state=st)
        self.save_btn.configure(state=st)
        self.close_btn.configure(state=st)

    def _render_rows(self) -> None:
        for child in self.scroll.winfo_children():
            child.destroy()

        if not self._rules:
            ctk.CTkLabel(
                self.scroll,
                text="Нет разрешённых папок.\nНажмите «+ Добавить папку / диск» или «Скопировать права у...».",
                font=FONTS["body"],
                text_color=COLORS["text_muted"],
                justify="center",
            ).pack(pady=48)
            self.status_lbl.configure(text="Выдано папок: 0 (доступ закрыт ко всем данным)")
            return

        self.status_lbl.configure(text=f"Выдано папок: {len(self._rules)}")

        for idx, rule in enumerate(self._rules):
            row = ctk.CTkFrame(
                self.scroll,
                fg_color=COLORS["bg_card"],
                border_color=COLORS["border"],
                border_width=1,
                corner_radius=10,
            )
            row.pack(fill="x", padx=6, pady=4)

            top = ctk.CTkFrame(row, fg_color="transparent")
            top.pack(fill="x", padx=12, pady=(9, 4))

            ctk.CTkLabel(
                top,
                text=f"📁  {rule.normalized_path()}",
                font=FONTS["mono"],
                text_color=COLORS["text_primary"],
                anchor="w",
            ).pack(side="left", fill="x", expand=True)

            ctk.CTkButton(
                top,
                text="✕",
                width=28,
                height=26,
                corner_radius=7,
                fg_color=COLORS["danger_soft"],
                hover_color=COLORS["danger"],
                text_color=COLORS["danger_text"],
                font=FONTS["small_bold"],
                command=lambda i=idx: self._remove_rule(i),
            ).pack(side="right")

            bottom = ctk.CTkFrame(row, fg_color="transparent")
            bottom.pack(fill="x", padx=12, pady=(2, 9))

            lbl_read = "Только чтение"
            lbl_full = "Чтение и запись"
            seg = ctk.CTkSegmentedButton(
                bottom,
                values=[lbl_read, lbl_full],
                height=28,
                corner_radius=8,
                fg_color=COLORS["bg_input"],
                selected_color=COLORS["success"] if rule.level == LEVEL_FULL else COLORS["accent"],
                selected_hover_color=COLORS["success_hover"] if rule.level == LEVEL_FULL else COLORS["accent_hover"],
                unselected_color=COLORS["bg_input"],
                unselected_hover_color=COLORS["bg_elevated"],
                text_color=COLORS["text_primary"],
                font=FONTS["badge"],
            )
            seg.set(lbl_full if rule.level == LEVEL_FULL else lbl_read)

            def _make_lvl_cb(rule_idx: int, seg_widget: ctk.CTkSegmentedButton):
                def _cb(val: str) -> None:
                    is_full = val == lbl_full
                    self._rules[rule_idx].level = LEVEL_FULL if is_full else LEVEL_READ
                    seg_widget.configure(
                        selected_color=COLORS["success"] if is_full else COLORS["accent"],
                        selected_hover_color=COLORS["success_hover"] if is_full else COLORS["accent_hover"],
                    )
                return _cb

            seg.configure(command=_make_lvl_cb(idx, seg))
            seg.pack(side="left")

            sc_var = ctk.BooleanVar(value=rule.shortcut)

            def _make_sc_cb(rule_idx: int, var: ctk.BooleanVar):
                def _cb() -> None:
                    self._rules[rule_idx].shortcut = bool(var.get())
                return _cb

            ctk.CTkCheckBox(
                bottom,
                text="Ярлык на рабочем столе",
                variable=sc_var,
                command=_make_sc_cb(idx, sc_var),
                font=FONTS["small"],
                text_color=COLORS["text_secondary"],
                fg_color=COLORS["accent"],
                hover_color=COLORS["accent_hover"],
                border_color=COLORS["border_strong"],
                checkbox_width=17,
                checkbox_height=17,
            ).pack(side="right")

    def _add_folder(self) -> None:
        if self._busy:
            return
        chosen = filedialog.askdirectory(
            parent=self,
            title=f"Выберите папку или диск для {self.username}",
            mustexist=True,
        )
        if not chosen:
            return
        new_rule = AccessRule(path=chosen, level=LEVEL_READ, shortcut=True)
        norm = new_rule.normalized_path()
        if any(r.normalized_path().lower() == norm.lower() for r in self._rules):
            show_message_modal(self, "Уже добавлено", f"Папка «{norm}» уже есть в списке.", "info")
            return
        self._rules.append(new_rule)
        self._render_rows()

    def _remove_rule(self, idx: int) -> None:
        if self._busy or idx < 0 or idx >= len(self._rules):
            return
        del self._rules[idx]
        self._render_rows()

    def _open_clone_modal(self) -> None:
        if self._busy:
            return
        all_rules = load_all_access_rules()
        donors: list[tuple[str, int]] = []
        for emp in self.all_employees:
            if emp.username.lower() == self.username.lower() or emp.is_admin:
                continue
            cnt = 0
            for k, v in all_rules.items():
                if k.lower() == emp.username.lower():
                    cnt = len(v)
                    break
            donors.append((emp.username, cnt))
        donors.sort(key=lambda x: (-x[1], x[0].lower()))
        CloneAccessModal(self, self.username, donors, on_select_donor=self._run_clone)

    def _run_clone(self, donor_username: str) -> None:
        self._set_busy(True)
        self.status_lbl.configure(
            text=f"Копирование прав от «{donor_username}»...", text_color=COLORS["accent_text"]
        )
        self.progress.set(0.15)
        personal_dir = str(self.config.get("personal_disk_path") or r"C:\Yandex.Disk-Personal")

        def on_progress(txt: str, frac: float) -> None:
            self.after(0, lambda: (self.status_lbl.configure(text=txt), self.progress.set(frac)))

        def worker() -> None:
            try:
                f_cnt, s_cnt, logs = clone_user_access(
                    donor_username=donor_username,
                    target_username=self.username,
                    personal_disk_path=personal_dir,
                    on_progress=on_progress,
                )
                self.after(0, lambda: self._on_clone_done(donor_username, f_cnt, s_cnt, logs))
            except Exception as exc:
                self.after(0, lambda: self._on_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_clone_done(self, donor: str, f_cnt: int, s_cnt: int, logs: list[str]) -> None:
        self._rules = get_user_access_rules(self.username)
        self._set_busy(False)
        self.progress.set(1.0)
        self._render_rows()
        self.on_saved()
        show_message_modal(
            self,
            f"Права скопированы от «{donor}»",
            f"Скопировано папок: {f_cnt}\nСоздано/обновлено ярлыков: {s_cnt}\n\n" + "\n".join(logs),
            "success",
        )

    def _apply_rules(self) -> None:
        if self._busy:
            return
        self._set_busy(True)
        self.status_lbl.configure(text="Применение прав NTFS и ярлыков...", text_color=COLORS["accent_text"])
        self.progress.set(0.15)
        personal_dir = str(self.config.get("personal_disk_path") or r"C:\Yandex.Disk-Personal")
        snapshot = [AccessRule(r.path, r.level, r.shortcut) for r in self._rules]

        def on_progress(txt: str, frac: float) -> None:
            self.after(0, lambda: (self.status_lbl.configure(text=txt), self.progress.set(frac)))

        def worker() -> None:
            try:
                f_cnt, s_cnt, logs = apply_user_whitelist(
                    username=self.username,
                    new_rules=snapshot,
                    personal_disk_path=personal_dir,
                    on_progress=on_progress,
                )
                self.after(0, lambda: self._on_apply_done(f_cnt, s_cnt, logs))
            except Exception as exc:
                self.after(0, lambda: self._on_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_apply_done(self, f_cnt: int, s_cnt: int, logs: list[str]) -> None:
        self._set_busy(False)
        self.progress.set(1.0)
        self.status_lbl.configure(
            text=f"Готово! Активных папок: {f_cnt}, ярлыков: {s_cnt}",
            text_color=COLORS["success_text"],
        )
        self.on_saved()
        show_message_modal(
            self,
            f"Права применены — {self.username}",
            "\n".join(logs) if logs else "Список доступов очищен.",
            "success",
        )

    def _on_error(self, err: str) -> None:
        self._set_busy(False)
        self.progress.set(0)
        self.status_lbl.configure(text="Ошибка применения прав", text_color=COLORS["danger_text"])
        show_message_modal(self, "Ошибка настройки доступа", err, "error")


class AddEmployeeModal(BaseModal):
    """Modal for creating a new employee (Default-Deny + optional clone + .rdp + WireGuard)."""

    def __init__(
        self,
        parent,
        config: ConfigManager,
        employees: list[EmployeeInfo],
        on_created: Callable[[str], None],
    ) -> None:
        super().__init__(parent, title="Создать сотрудника", width=520, height=565)
        self.config = config
        self.existing_usernames = [e.username for e in employees]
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
        ).pack(fill="x", padx=22, pady=(16, 2))

        ctk.CTkLabel(
            card,
            text="По умолчанию доступ ко всем данным закрыт (Default-Deny). Права можно скопировать сразу.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(0, 12))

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
            height=36,
            corner_radius=10,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            text_color=COLORS["text_primary"],
            font=FONTS["body"],
        )
        self.login_entry.pack(fill="x", padx=22, pady=(0, 10))

        # Password
        ctk.CTkLabel(
            card,
            text="Пароль",
            font=FONTS["small_bold"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(0, 4))

        pass_row = ctk.CTkFrame(card, fg_color="transparent")
        pass_row.pack(fill="x", padx=22, pady=(0, 6))

        self.pass_entry = ctk.CTkEntry(
            pass_row,
            placeholder_text="Введите или сгенерируйте пароль",
            show="•",
            height=36,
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
            height=36,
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
            checkbox_width=17,
            checkbox_height=17,
        ).pack(anchor="w", padx=22, pady=(0, 12))

        # Role
        ctk.CTkLabel(
            card,
            text="Роль доступа",
            font=FONTS["small_bold"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(0, 5))

        self.role_seg = ctk.CTkSegmentedButton(
            card,
            values=["Сотрудник", "Администратор"],
            height=34,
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
        self.role_seg.pack(fill="x", padx=22, pady=(0, 12))

        # Optional: Clone whitelist from existing employee
        ctk.CTkLabel(
            card,
            text="Скопировать права доступа к папкам у:",
            font=FONTS["small_bold"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(0, 5))

        all_rules = load_all_access_rules()
        self._donor_map: dict[str, str | None] = {"Нет (без доступа по умолчанию)": None}
        donor_options = ["Нет (без доступа по умолчанию)"]
        for emp in employees:
            if emp.is_admin:
                continue
            cnt = 0
            for k, v in all_rules.items():
                if k.lower() == emp.username.lower():
                    cnt = len(v)
                    break
            lbl = f"{emp.username}  ({_plural_folders(cnt)})"
            self._donor_map[lbl] = emp.username
            donor_options.append(lbl)

        self.donor_menu = ctk.CTkOptionMenu(
            card,
            values=donor_options,
            height=34,
            corner_radius=9,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["bg_elevated"],
            button_hover_color=COLORS["bg_elevated_hover"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_card_hover"],
            dropdown_text_color=COLORS["text_primary"],
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
        )
        self.donor_menu.set(donor_options[0])
        self.donor_menu.pack(fill="x", padx=22, pady=(0, 12))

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
            checkbox_width=19,
            checkbox_height=19,
        ).pack(anchor="w", padx=22, pady=(0, 12))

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
            height=7,
            corner_radius=4,
            fg_color=COLORS["bg_input"],
            progress_color=COLORS["accent"],
        )
        self.progress.set(0)
        self.progress.pack(fill="x", padx=22, pady=(0, 14))

        # Action buttons
        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=22, pady=(0, 16))

        self.create_btn = ctk.CTkButton(
            btn_row,
            text="Создать сотрудника",
            width=175,
            height=38,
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
            height=38,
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
        donor = self._donor_map.get(self.donor_menu.get())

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
                # 1. Windows user (Default-Deny)
                self._set_step("1/4 Создание учётной записи Windows (Default-Deny)...", 0.20)
                win_warnings = create_employee_user(
                    username=username,
                    password=password,
                    is_admin_role=is_admin_role,
                )
                warnings.extend(win_warnings)

                # 2. Generate .rdp file
                self._set_step("2/4 Генерация файла подключения .rdp...", 0.45)
                emp_dir = self.config.get_employee_dir(username)
                server_ip = str(cfg.get("server_ip") or "192.168.1.110")
                generate_rdp_file(emp_dir, username, server_ip)

                # 3. WireGuard + Keenetic RCI API
                if create_wg:
                    self._set_step("3/4 Настройка WireGuard на роутере Keenetic...", 0.70)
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

                # 4. Optional clone whitelist from donor
                if donor:
                    self._set_step(f"4/4 Копирование прав папок от «{donor}»...", 0.90)
                    personal_dir = str(cfg.get("personal_disk_path") or r"C:\Yandex.Disk-Personal")
                    clone_user_access(donor, username, personal_disk_path=personal_dir)

                self._set_step("Готово!", 1.0)
                self.after(0, lambda: self._finish_ok(username, emp_dir, warnings))
            except Exception as exc:
                self.after(0, lambda: self._finish_err(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _finish_ok(self, username: str, emp_dir, warnings: list[str]) -> None:
        parent = self.master
        self.destroy()
        self.on_created(username)
        msg = f"Пользователь «{username}» создан.\nФайлы .rdp / .conf сохранены в:\n{emp_dir}"
        if warnings:
            msg += "\n\nЗамечания:\n• " + "\n• ".join(warnings)
        show_export_done_modal(
            parent,
            title=f"Сотрудник «{username}» создан",
            message=msg,
            on_open_folder=lambda: open_folder(emp_dir, create_if_missing=True),
            kind="warning" if warnings else "success",
        )

    def _finish_err(self, error_text: str) -> None:
        self._busy = False
        self.create_btn.configure(state="normal", text="Создать сотрудника")
        self.cancel_btn.configure(state="normal")
        self.status_lbl.configure(text="Произошла ошибка", text_color=COLORS["danger_text"])
        self.progress.set(0)
        show_message_modal(self, "Ошибка создания сотрудника", error_text, "error")


class EmployeeCard(ctk.CTkFrame):
    """Clean employee card: Access setup, WG/RDP Export, live RDP controls, and compact More menu."""

    def __init__(
        self,
        master,
        emp: EmployeeInfo,
        whitelist_count: int,
        on_access: Callable[[EmployeeInfo], None],
        on_export: Callable[[EmployeeInfo], None],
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
        container.pack(fill="x", padx=16, pady=12)

        # Row 1: Avatar + Name + Role + Whitelist badge on left, Status pill on right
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
        ctk.CTkLabel(
            left,
            text=_initials(emp.username),
            width=36,
            height=36,
            corner_radius=18,
            fg_color=avatar_bg,
            text_color=avatar_fg,
            font=FONTS["small_bold"],
        ).pack(side="left", padx=(0, 12))

        display_name = f"{emp.username}  (Вы)" if emp.is_current_user else emp.username
        ctk.CTkLabel(
            left,
            text=display_name,
            font=FONTS["card_title"],
            text_color=COLORS["text_primary"] if emp.enabled else COLORS["text_muted"],
        ).pack(side="left", padx=(0, 8))

        if emp.is_admin:
            StatusPill(
                left,
                text="Админ",
                fg_color=COLORS["indigo_soft"],
                text_color=COLORS["indigo_text"],
            ).pack(side="left", padx=(0, 6))
        else:
            StatusPill(
                left,
                text="Сотрудник",
                fg_color=COLORS["offline_soft"],
                text_color=COLORS["offline_text"],
            ).pack(side="left", padx=(0, 6))

            if whitelist_count > 0:
                StatusPill(
                    left,
                    text=f"📂 {_plural_folders(whitelist_count)}",
                    fg_color=COLORS["accent_soft"],
                    text_color=COLORS["accent_text"],
                ).pack(side="left")

        # Status badge on right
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

        # Row 2: Live RDP controls (left) | Primary Access/Export/More actions (right)
        actions_row = ctk.CTkFrame(container, fg_color="transparent")
        actions_row.pack(fill="x", pady=(10, 0))

        rdp_group = ctk.CTkFrame(actions_row, fg_color="transparent")
        rdp_group.pack(side="left")

        main_group = ctk.CTkFrame(actions_row, fg_color="transparent")
        main_group.pack(side="right")

        btn_h = 33
        online_state = "normal" if emp.is_online else "disabled"

        ctk.CTkButton(
            rdp_group,
            text="👁 Подсмотреть",
            width=118,
            height=btn_h,
            corner_radius=9,
            state=online_state,
            fg_color=COLORS["bg_elevated"] if emp.is_online else COLORS["bg_input"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"] if emp.is_online else COLORS["text_muted"],
            font=FONTS["small_bold"],
            command=lambda: on_view(emp),
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            rdp_group,
            text="🖱 Помочь",
            width=96,
            height=btn_h,
            corner_radius=9,
            state=online_state,
            fg_color=COLORS["accent"] if emp.is_online else COLORS["bg_input"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF" if emp.is_online else COLORS["text_muted"],
            font=FONTS["small_bold"],
            command=lambda: on_control(emp),
        ).pack(side="left")

        # Primary action 1: Настроить доступы (whitelist + clone)
        if not emp.is_admin:
            ctk.CTkButton(
                main_group,
                text="📂 Настроить доступы",
                width=165,
                height=btn_h,
                corner_radius=9,
                fg_color=COLORS["indigo_soft"],
                hover_color=COLORS["accent"],
                border_color=COLORS["indigo_text"],
                border_width=1,
                text_color=COLORS["indigo_text"],
                font=FONTS["small_bold"],
                command=lambda: on_access(emp),
            ).pack(side="left", padx=(0, 6))

        # Primary action 2: Выгрузить доступы (WG + RDP)
        ctk.CTkButton(
            main_group,
            text="📤 Выгрузить доступы",
            width=162,
            height=btn_h,
            corner_radius=9,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            border_color=COLORS["border_strong"],
            border_width=1,
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=lambda: on_export(emp),
        ).pack(side="left", padx=(0, 6))

        # Compact "Ещё" dropdown menu (Password, Block/Unblock, Kick, Open folder)
        more_items = ["⋯ Ещё", "🔑 Сменить пароль", "📁 Открыть папку"]
        if emp.is_online:
            more_items.append("🔌 Выкинуть из сессии")
        if not emp.is_current_user:
            more_items.append("🔒 Заблокировать" if emp.enabled else "🔓 Разблокировать")

        more_menu = ctk.CTkOptionMenu(
            main_group,
            values=more_items,
            width=102,
            height=btn_h,
            corner_radius=9,
            fg_color=COLORS["bg_elevated"],
            button_color=COLORS["bg_elevated_hover"],
            button_hover_color=COLORS["border_strong"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_card_hover"],
            dropdown_text_color=COLORS["text_primary"],
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
        )
        more_menu.set("⋯ Ещё")

        def _on_more(choice: str) -> None:
            more_menu.set("⋯ Ещё")
            if choice == "🔑 Сменить пароль":
                on_password(emp)
            elif choice == "📁 Открыть папку":
                on_files(emp)
            elif choice == "🔌 Выкинуть из сессии":
                on_kick(emp)
            elif choice in ("🔒 Заблокировать", "🔓 Разблокировать"):
                on_toggle_block(emp)

        more_menu.configure(command=_on_more)
        more_menu.pack(side="left")


class EmployeesTab(ctk.CTkFrame):
    """Main tab: Employees list, universal folder whitelist, WG/RDP export & Base Isolation."""

    def __init__(self, master, config: ConfigManager, toast: ToastManager) -> None:
        super().__init__(master, fg_color="transparent")
        self.config = config
        self.toast = toast
        self._employees: list[EmployeeInfo] = []
        self._rules_counts: dict[str, int] = {}
        self._loading = False

        # Top header bar
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=28, pady=(22, 10))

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

        # Header action bar: + Создать сотрудника | Выгрузить все доступы | Защита сервера | ↻
        controls = ctk.CTkFrame(header, fg_color="transparent")
        controls.pack(side="right", anchor="center")

        self.add_btn = ctk.CTkButton(
            controls,
            text="+ Создать сотрудника",
            width=182,
            height=38,
            corner_radius=10,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            font=FONTS["small_bold"],
            command=self._open_add_modal,
        )
        self.add_btn.pack(side="left", padx=(0, 8))

        self.export_all_btn = ctk.CTkButton(
            controls,
            text="📤 Выгрузить все доступы",
            width=190,
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            border_color=COLORS["border_strong"],
            border_width=1,
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=self._export_all_accesses,
        )
        self.export_all_btn.pack(side="left", padx=(0, 8))

        self.isolate_btn = ctk.CTkButton(
            controls,
            text="🛡 Защита сервера",
            width=148,
            height=38,
            corner_radius=10,
            fg_color=COLORS["warning_soft"],
            hover_color=COLORS["warning"],
            border_color=COLORS["warning"],
            border_width=1,
            text_color=COLORS["warning_text"],
            font=FONTS["small_bold"],
            command=self._confirm_base_isolation,
        )
        self.isolate_btn.pack(side="left", padx=(0, 8))

        self.refresh_btn = ctk.CTkButton(
            controls,
            text="↻",
            width=38,
            height=38,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text_primary"],
            font=FONTS["section_title"],
            command=self.refresh_users,
        )
        self.refresh_btn.pack(side="left")

        # Subtle search / filter bar
        filter_bar = ctk.CTkFrame(self, fg_color="transparent")
        filter_bar.pack(fill="x", padx=28, pady=(0, 10))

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
        self.refresh_btn.configure(state="disabled")

        def worker() -> None:
            try:
                users = get_local_users()
                all_rules = load_all_access_rules()
                counts = {k.lower(): len(v) for k, v in all_rules.items()}
                self.after(0, lambda: self._on_users_loaded(users, counts))
            except Exception as exc:
                self.after(0, lambda: self._on_users_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_users_loaded(self, users: list[EmployeeInfo], counts: dict[str, int]) -> None:
        self._loading = False
        self.refresh_btn.configure(state="normal")
        self._employees = users
        self._rules_counts = counts

        total = len(users)
        online = sum(1 for u in users if u.is_online)
        blocked = sum(1 for u in users if not u.enabled)
        self.summary_lbl.configure(
            text=f"Всего: {total}  ·  Онлайн: {online}  ·  Заблокировано: {blocked}"
        )
        self._render_cards()

    def _on_users_error(self, err: str) -> None:
        self._loading = False
        self.refresh_btn.configure(state="normal")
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
                whitelist_count=self._rules_counts.get(emp.username.lower(), 0),
                on_access=self._open_access_modal,
                on_export=self._export_single_access,
                on_view=self._handle_view,
                on_control=self._handle_control,
                on_kick=self._handle_kick,
                on_toggle_block=self._handle_toggle_block,
                on_password=self._handle_password,
                on_files=self._handle_files,
            )
            card.pack(fill="x", padx=6, pady=5)

    def _open_add_modal(self) -> None:
        AddEmployeeModal(
            self.winfo_toplevel(),
            config=self.config,
            employees=self._employees,
            on_created=lambda _u: self.refresh_users(),
        )

    def _open_access_modal(self, emp: EmployeeInfo) -> None:
        EmployeeAccessModal(
            self.winfo_toplevel(),
            username=emp.username,
            config=self.config,
            all_employees=self._employees,
            on_saved=self.refresh_users,
        )

    def _export_single_access(self, emp: EmployeeInfo) -> None:
        dest = filedialog.askdirectory(
            parent=self.winfo_toplevel(),
            title=f"Куда выгрузить доступы (WireGuard + RDP) для {emp.username}?",
            mustexist=True,
        )
        if not dest:
            return

        def worker() -> None:
            try:
                res = export_employee_access(emp.username, dest, self.config)
                self.after(0, lambda: self._on_single_export_done(res))
            except Exception as exc:
                self.after(
                    0,
                    lambda: show_message_modal(
                        self.winfo_toplevel(), "Ошибка выгрузки доступов", str(exc), "error"
                    ),
                )

        threading.Thread(target=worker, daemon=True).start()

    def _on_single_export_done(self, res) -> None:
        files_list = [f"{res.username}.rdp", "Инструкция.txt"] + list(res.wg_files)
        msg = f"Файлы сохранены в:\n{res.export_dir}\n\nВыгружено:\n• " + "\n• ".join(files_list)
        if res.warnings:
            msg += "\n\n⚠ Предупреждение:\n" + "\n".join(res.warnings)

        self.toast.show(f"Доступы «{res.username}» выгружены", "warning" if res.warnings else "success")
        show_export_done_modal(
            self.winfo_toplevel(),
            title=f"Доступы выгружены — {res.username}",
            message=msg,
            on_open_folder=lambda: open_folder(res.export_dir),
            kind="warning" if res.warnings else "success",
        )

    def _export_all_accesses(self) -> None:
        usernames = [e.username for e in self._employees]
        if not usernames:
            show_message_modal(
                self.winfo_toplevel(), "Список пуст", "Нет сотрудников для выгрузки доступов.", "info"
            )
            return

        dest = filedialog.askdirectory(
            parent=self.winfo_toplevel(),
            title="Куда выгрузить доступы (WireGuard + RDP) всех сотрудников?",
            mustexist=True,
        )
        if not dest:
            return

        self.export_all_btn.configure(state="disabled", text="Выгрузка...")

        def worker() -> None:
            try:
                batch_dir, results = export_all_employees_access(usernames, dest, self.config)
                self.after(0, lambda: self._on_all_export_done(batch_dir, results))
            except Exception as exc:
                self.after(
                    0,
                    lambda: (
                        self.export_all_btn.configure(state="normal", text="📤 Выгрузить все доступы"),
                        show_message_modal(
                            self.winfo_toplevel(), "Ошибка выгрузки", str(exc), "error"
                        ),
                    ),
                )

        threading.Thread(target=worker, daemon=True).start()

    def _on_all_export_done(self, batch_dir, results) -> None:
        self.export_all_btn.configure(state="normal", text="📤 Выгрузить все доступы")
        total = len(results)
        with_wg = sum(1 for r in results if r.wg_files)
        all_warnings = [w for r in results for w in r.warnings]

        msg = (
            f"Выгружено доступов: {total} из {total}\n"
            f"С ключами WireGuard (.conf): {with_wg} из {total}\n\n"
            f"Папка выгрузки:\n{batch_dir}"
        )
        if all_warnings:
            msg += f"\n\n⚠ Без .conf файла: {len(all_warnings)} сотр. (для них выгружены .rdp и Инструкция.txt)."

        self.toast.show(f"Выгружено доступов: {total} из {total}", "success")
        show_export_done_modal(
            self.winfo_toplevel(),
            title="Все доступы выгружены",
            message=msg,
            on_open_folder=lambda: open_folder(batch_dir),
            kind="warning" if all_warnings else "success",
        )

    def _confirm_base_isolation(self) -> None:
        def do_isolate() -> None:
            self.isolate_btn.configure(state="disabled", text="Изоляция...")
            self.toast.show("Применение базовой изоляции сервера (Default-Deny)...", "info")

            def worker() -> None:
                try:
                    logs = apply_base_server_isolation(self.config)
                    self.after(
                        0,
                        lambda: (
                            self.isolate_btn.configure(state="normal", text="🛡 Защита сервера"),
                            self.toast.show("Базовая изоляция сервера применена", "success"),
                            show_message_modal(
                                self.winfo_toplevel(),
                                "Защита сервера применена",
                                "\n".join(logs),
                                "success",
                            ),
                        ),
                    )
                except Exception as exc:
                    self.after(
                        0,
                        lambda: (
                            self.isolate_btn.configure(state="normal", text="🛡 Защита сервера"),
                            show_message_modal(
                                self.winfo_toplevel(), "Ошибка изоляции сервера", str(exc), "error"
                            ),
                        ),
                    )

            threading.Thread(target=worker, daemon=True).start()

        show_confirm_modal(
            self.winfo_toplevel(),
            title="Применить базовую изоляцию сервера?",
            message="Закроет для обычных сотрудников доступ по умолчанию ко всем дополнительным дискам "
            "(D:\\, E:\\, F:\\...) и папкам данных на C:\\ (Yandex.Disk, Shared, Projects, AI-Env, Data).\n\n"
            "Системные папки Windows и программы (PRO100, Program Files и т.д.) НЕ затрагиваются. "
            "Полный доступ Boss-X и Boss-Y сохраняется.",
            confirm_text="Применить защиту",
            danger=False,
            on_confirm=do_isolate,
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
                        if emp.is_online and emp.session_id is not None:
                            try:
                                logoff_session(emp.session_id)
                            except WindowsSystemError as exc:
                                notes.append(f"Не удалось завершить сессию: {exc}")

                        set_user_enabled(emp.username, False)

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
