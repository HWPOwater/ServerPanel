"""Tab 4: Yandex.Disk NTFS folder permissions & automatic Desktop shortcuts."""

from __future__ import annotations

import threading
from typing import Callable

import customtkinter as ctk

from config_manager import ConfigManager
from personal_disk_manager import (
    PersonalDiskStatus,
    inspect_personal_disk_status,
    setup_personal_disk_all,
)
from ui_components import StatusPill, ToastManager, show_message_modal
from ui_theme import COLORS, FONTS
from windows_manager import EmployeeInfo
from yandex_disk_manager import (
    PERM_FULL,
    PERM_NONE,
    PERM_READ,
    FolderNode,
    apply_user_permissions_batch,
    get_non_admin_employees,
    read_user_permissions,
    repair_owner_permissions,
    resolve_yandex_owner,
    scan_yandex_folders,
    sync_all_employees_shortcuts,
    sync_user_shortcuts_folder,
)

LABEL_NONE = "Нет доступа"
LABEL_READ = "Только чтение"
LABEL_FULL = "Полный доступ"

PERM_TO_LABEL = {
    PERM_NONE: LABEL_NONE,
    PERM_READ: LABEL_READ,
    PERM_FULL: LABEL_FULL,
}
LABEL_TO_PERM = {v: k for k, v in PERM_TO_LABEL.items()}

PERM_COLORS = {
    PERM_NONE: (COLORS["bg_elevated_hover"], COLORS["border_strong"]),
    PERM_READ: (COLORS["accent"], COLORS["accent_hover"]),
    PERM_FULL: (COLORS["success"], COLORS["success_hover"]),
}


class FolderPermRow(ctk.CTkFrame):
    """Single 1st- or 2nd-level folder row with 3-state segmented permission toggle."""

    def __init__(
        self,
        master,
        node: FolderNode,
        current_perm: str,
        is_modified: bool,
        is_expanded: bool,
        on_toggle_expand: Callable[[str], None] | None,
        on_perm_change: Callable[[FolderNode, str], None],
    ) -> None:
        is_sub = node.level >= 2
        super().__init__(
            master,
            fg_color=COLORS["bg_input"] if is_sub else COLORS["bg_card"],
            border_color=COLORS["warning"] if is_modified else COLORS["border"],
            border_width=1,
            corner_radius=11 if is_sub else 13,
        )
        self.node = node
        self._on_perm_change = on_perm_change

        inner = ctk.CTkFrame(self, fg_color="transparent")
        inner.pack(fill="x", padx=14, pady=9 if is_sub else 11)

        # Left side: chevron / indent + folder icon + name
        left = ctk.CTkFrame(inner, fg_color="transparent")
        left.pack(side="left", fill="x", expand=True)

        if not is_sub:
            if node.children:
                chevron = "▾" if is_expanded else "▸"
                ctk.CTkButton(
                    left,
                    text=chevron,
                    width=26,
                    height=26,
                    corner_radius=7,
                    fg_color=COLORS["bg_elevated"],
                    hover_color=COLORS["bg_elevated_hover"],
                    text_color=COLORS["text_primary"],
                    font=FONTS["small_bold"],
                    command=lambda k=node.key: on_toggle_expand(k) if on_toggle_expand else None,
                ).pack(side="left", padx=(0, 8))
            else:
                ctk.CTkFrame(left, width=26, height=26, fg_color="transparent").pack(
                    side="left", padx=(0, 8)
                )
        else:
            ctk.CTkLabel(
                left,
                text="└",
                width=22,
                font=FONTS["body"],
                text_color=COLORS["text_muted"],
            ).pack(side="left", padx=(8, 4))

        icon = "📂" if (is_expanded and node.children) else "📁"
        ctk.CTkLabel(
            left,
            text=f"{icon}  {node.name}",
            font=FONTS["body"] if is_sub else FONTS["body_bold"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(side="left")

        if not is_sub and node.children:
            StatusPill(
                left,
                text=f"{len(node.children)} подпап.",
                fg_color=COLORS["offline_soft"],
                text_color=COLORS["text_muted"],
            ).pack(side="left", padx=(10, 0))

        if is_modified:
            StatusPill(
                left,
                text="изменено",
                fg_color=COLORS["warning_soft"],
                text_color=COLORS["warning_text"],
            ).pack(side="left", padx=(8, 0))

        # Right side: 3-position segmented button
        sel_col, sel_hover = PERM_COLORS.get(current_perm, PERM_COLORS[PERM_NONE])
        self.seg = ctk.CTkSegmentedButton(
            inner,
            values=[LABEL_NONE, LABEL_READ, LABEL_FULL],
            height=32,
            corner_radius=9,
            fg_color=COLORS["bg_root"],
            selected_color=sel_col,
            selected_hover_color=sel_hover,
            unselected_color=COLORS["bg_root"],
            unselected_hover_color=COLORS["bg_elevated"],
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=self._handle_change,
        )
        self.seg.set(PERM_TO_LABEL.get(current_perm, LABEL_NONE))
        self.seg.pack(side="right", padx=(12, 0))

    def _handle_change(self, selected_label: str) -> None:
        perm = LABEL_TO_PERM.get(selected_label, PERM_NONE)
        sel_col, sel_hover = PERM_COLORS.get(perm, PERM_COLORS[PERM_NONE])
        self.seg.configure(selected_color=sel_col, selected_hover_color=sel_hover)
        self._on_perm_change(self.node, perm)


class YandexDiskTab(ctk.CTkFrame):
    """Visual NTFS permissions management tab for C:\\Yandex.Disk."""

    def __init__(self, master, config: ConfigManager, toast: ToastManager) -> None:
        super().__init__(master, fg_color="transparent")
        self.config = config
        self.toast = toast

        self._employees: list[EmployeeInfo] = []
        self._selected_user: str = ""
        self._folders: list[FolderNode] = []
        self._expanded_keys: set[str] = set()
        self._original_perms: dict[str, str] = {}
        self._pending_perms: dict[str, str] = {}
        self._busy = False

        # Header
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=28, pady=(24, 14))

        title_block = ctk.CTkFrame(header, fg_color="transparent")
        title_block.pack(side="left")

        ctk.CTkLabel(
            title_block,
            text="Яндекс Диск",
            font=FONTS["page_title"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        self.subtitle_lbl = ctk.CTkLabel(
            title_block,
            text=f"Управление правами доступа (NTFS) к папкам в {self._root_path()}",
            font=FONTS["page_sub"],
            text_color=COLORS["text_secondary"],
        )
        self.subtitle_lbl.pack(anchor="w", pady=(2, 0))

        # Top right action buttons
        controls = ctk.CTkFrame(header, fg_color="transparent")
        controls.pack(side="right", anchor="center")

        self.refresh_btn = ctk.CTkButton(
            controls,
            text="↻ Обновить список",
            width=155,
            height=40,
            corner_radius=10,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text_primary"],
            font=FONTS["body_bold"],
            command=self.refresh_all,
        )
        self.refresh_btn.pack(side="left", padx=(0, 10))

        self.apply_btn = ctk.CTkButton(
            controls,
            text="✓ Применить права",
            width=175,
            height=40,
            corner_radius=10,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            font=FONTS["body_bold"],
            command=self._apply_changes,
        )
        self.apply_btn.pack(side="left")

        # Compact Personal Yandex Disk (Boss-X / Boss-Y) isolation card
        self.personal_card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["indigo_text"],
            border_width=1,
            corner_radius=13,
        )
        self.personal_card.pack(fill="x", padx=28, pady=(0, 10))

        pc_inner = ctk.CTkFrame(self.personal_card, fg_color="transparent")
        pc_inner.pack(fill="x", padx=18, pady=11)

        pc_top = ctk.CTkFrame(pc_inner, fg_color="transparent")
        pc_top.pack(fill="x")

        pc_title_col = ctk.CTkFrame(pc_top, fg_color="transparent")
        pc_title_col.pack(side="left")

        ctk.CTkLabel(
            pc_title_col,
            text="🔒 Личный Яндекс Диск (Boss-X / Boss-Y)",
            font=FONTS["body_bold"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        self.personal_path_lbl = ctk.CTkLabel(
            pc_title_col,
            text=self._personal_disk_path(),
            font=FONTS["mono"],
            text_color=COLORS["text_muted"],
        )
        self.personal_path_lbl.pack(anchor="w")

        self.personal_apply_btn = ctk.CTkButton(
            pc_top,
            text="🔒 Применить права и создать ярлыки",
            width=265,
            height=34,
            corner_radius=9,
            fg_color=COLORS["indigo_soft"],
            hover_color=COLORS["accent"],
            border_color=COLORS["indigo_text"],
            border_width=1,
            text_color=COLORS["indigo_text"],
            font=FONTS["small_bold"],
            command=self._apply_personal_disk,
        )
        self.personal_apply_btn.pack(side="right")

        pc_pills = ctk.CTkFrame(pc_inner, fg_color="transparent")
        pc_pills.pack(fill="x", pady=(8, 0))

        self.pd_folder_pill = StatusPill(
            pc_pills,
            text="Папка: проверка...",
            fg_color=COLORS["offline_soft"],
            text_color=COLORS["offline_text"],
        )
        self.pd_folder_pill.pack(side="left", padx=(0, 8))

        self.pd_acl_pill = StatusPill(
            pc_pills,
            text="Права: проверка...",
            fg_color=COLORS["offline_soft"],
            text_color=COLORS["offline_text"],
        )
        self.pd_acl_pill.pack(side="left", padx=(0, 8))

        self.pd_lnk_pill = StatusPill(
            pc_pills,
            text="Ярлыки: проверка...",
            fg_color=COLORS["offline_soft"],
            text_color=COLORS["offline_text"],
        )
        self.pd_lnk_pill.pack(side="left")

        # Employee selector + Shortcut checkbox card
        toolbar = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=13,
        )
        toolbar.pack(fill="x", padx=28, pady=(0, 12))

        tb_inner = ctk.CTkFrame(toolbar, fg_color="transparent")
        tb_inner.pack(fill="x", padx=18, pady=12)

        top_tb = ctk.CTkFrame(tb_inner, fg_color="transparent")
        top_tb.pack(fill="x")

        ctk.CTkLabel(
            top_tb,
            text="Сотрудник:",
            font=FONTS["body_bold"],
            text_color=COLORS["text_secondary"],
        ).pack(side="left", padx=(0, 10))

        self.user_menu = ctk.CTkOptionMenu(
            top_tb,
            values=["Загрузка..."],
            width=195,
            height=34,
            corner_radius=9,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["bg_elevated"],
            button_hover_color=COLORS["bg_elevated_hover"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_card_hover"],
            dropdown_text_color=COLORS["text_primary"],
            text_color=COLORS["text_primary"],
            font=FONTS["body_bold"],
            command=self._on_user_selected,
        )
        self.user_menu.pack(side="left")

        sc_btns = ctk.CTkFrame(top_tb, fg_color="transparent")
        sc_btns.pack(side="right")

        self.sync_one_btn = ctk.CTkButton(
            sc_btns,
            text="🔗 Обновить ярлыки",
            width=155,
            height=34,
            corner_radius=9,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=self._sync_selected_shortcuts,
        )
        self.sync_one_btn.pack(side="left", padx=(0, 8))

        self.sync_all_btn = ctk.CTkButton(
            sc_btns,
            text="🔗 Обновить ярлыки всем",
            width=185,
            height=34,
            corner_radius=9,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=self._sync_all_shortcuts,
        )
        self.sync_all_btn.pack(side="left")

        bottom_tb = ctk.CTkFrame(tb_inner, fg_color="transparent")
        bottom_tb.pack(fill="x", pady=(10, 0))

        self.shortcuts_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            bottom_tb,
            text="Автоматически создавать/удалять ярлыки на рабочем столе сотрудника",
            variable=self.shortcuts_var,
            font=FONTS["small"],
            text_color=COLORS["text_primary"],
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            border_color=COLORS["border_strong"],
            checkbox_width=18,
            checkbox_height=18,
        ).pack(side="left")

        self.repair_owner_btn = ctk.CTkButton(
            bottom_tb,
            text="🔧 Починить права владельца",
            width=215,
            height=30,
            corner_radius=8,
            fg_color=COLORS["warning_soft"],
            hover_color=COLORS["warning"],
            border_color=COLORS["warning"],
            border_width=1,
            text_color=COLORS["warning_text"],
            font=FONTS["small_bold"],
            command=self._repair_owner_rights,
        )
        self.repair_owner_btn.pack(side="right")

        # Scrollable folder list
        self.scroll = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color=COLORS["bg_elevated"],
            scrollbar_button_hover_color=COLORS["border_strong"],
        )
        self.scroll.pack(fill="both", expand=True, padx=22, pady=(0, 8))

        # Bottom status & progress bar
        status_card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=12,
        )
        status_card.pack(fill="x", padx=28, pady=(0, 16))

        st_inner = ctk.CTkFrame(status_card, fg_color="transparent")
        st_inner.pack(fill="x", padx=16, pady=10)

        self.status_lbl = ctk.CTkLabel(
            st_inner,
            text="Готово к настройке прав доступа",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        )
        self.status_lbl.pack(fill="x", pady=(0, 5))

        self.progress = ctk.CTkProgressBar(
            st_inner,
            height=6,
            corner_radius=3,
            fg_color=COLORS["bg_input"],
            progress_color=COLORS["accent"],
        )
        self.progress.set(0)
        self.progress.pack(fill="x")

        self.refresh_all()

    def _root_path(self) -> str:
        return str(self.config.get("yandex_disk_folder") or r"C:\Yandex.Disk")

    def _personal_disk_path(self) -> str:
        return str(self.config.get("personal_disk_path") or r"C:\Yandex.Disk-Personal")

    def _owner_account(self) -> str:
        return resolve_yandex_owner(str(self.config.get("yandex_disk_owner") or ""))

    def on_config_updated(self) -> None:
        self.subtitle_lbl.configure(
            text=f"Управление правами доступа (NTFS) к папкам в {self._root_path()}"
        )
        self.personal_path_lbl.configure(text=self._personal_disk_path())
        self.refresh_all()

    def _all_folder_nodes(self) -> list[FolderNode]:
        flat: list[FolderNode] = []
        for node in self._folders:
            flat.append(node)
            flat.extend(node.children)
        return flat

    def _set_busy(self, busy: bool, status_text: str | None = None) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self.refresh_btn.configure(state=state)
        self.apply_btn.configure(state=state)
        self.user_menu.configure(state=state)
        self.sync_one_btn.configure(state=state)
        self.sync_all_btn.configure(state=state)
        self.repair_owner_btn.configure(state=state)
        self.personal_apply_btn.configure(state=state)
        if status_text is not None:
            self.status_lbl.configure(text=status_text)

    def refresh_all(self) -> None:
        """Reload non-admin employees, scan Yandex.Disk folders, and read NTFS ACLs."""
        if self._busy:
            return

        root_dir = self._root_path()
        personal_dir = self._personal_disk_path()
        self.subtitle_lbl.configure(
            text=f"Управление правами доступа (NTFS) к папкам в {root_dir}"
        )
        self.personal_path_lbl.configure(text=personal_dir)
        self._set_busy(True, "Загрузка списка сотрудников и сканирование папок...")
        self.progress.set(0.2)

        def worker() -> None:
            try:
                personal_status = inspect_personal_disk_status(personal_dir)
                employees = get_non_admin_employees()
                folders: list[FolderNode] = []
                folder_err: str | None = None
                try:
                    folders = scan_yandex_folders(root_dir, exclude_personal_path=personal_dir)
                except Exception as exc:
                    folder_err = str(exc)

                # Keep previously selected user if still present
                usernames = [e.username for e in employees]
                chosen = self._selected_user if self._selected_user in usernames else (
                    usernames[0] if usernames else ""
                )

                perms: dict[str, str] = {}
                if chosen and folders:
                    all_paths: list[str] = []
                    for n in folders:
                        all_paths.append(n.key)
                        all_paths.extend(c.key for c in n.children)
                    perms = read_user_permissions(chosen, all_paths)

                self.after(
                    0,
                    lambda: (
                        self.update_personal_disk_status(personal_status),
                        self._on_refresh_done(employees, chosen, folders, perms, folder_err),
                    ),
                )
            except Exception as exc:
                self.after(0, lambda: self._on_refresh_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def update_personal_disk_status(self, st: PersonalDiskStatus) -> None:
        """Update Personal Disk status pills in UI."""
        self.personal_path_lbl.configure(text=st.path)
        if st.folder_exists:
            self.pd_folder_pill.configure_pill(
                "● Папка создана", COLORS["success_soft"], COLORS["success_text"]
            )
        else:
            self.pd_folder_pill.configure_pill(
                "● Папка не создана", COLORS["warning_soft"], COLORS["warning_text"]
            )

        if st.acl_valid:
            self.pd_acl_pill.configure_pill(
                "● Права: только Boss-X / Boss-Y", COLORS["success_soft"], COLORS["success_text"]
            )
            self.personal_card.configure(border_color=COLORS["border"])
        elif not st.folder_exists:
            self.pd_acl_pill.configure_pill(
                "● Права: не настроены", COLORS["offline_soft"], COLORS["offline_text"]
            )
            self.personal_card.configure(border_color=COLORS["border"])
        else:
            issues = []
            if not st.boss_y_full:
                issues.append("нет прав Boss-Y")
            if st.unauthorized_principals:
                issues.append("есть лишний доступ")
            if not st.inheritance_disabled:
                issues.append("включено наследование")
            detail = ", ".join(issues) if issues else "требуется настройка"
            self.pd_acl_pill.configure_pill(
                f"⚠ Права: {detail}", COLORS["danger_soft"], COLORS["danger_text"]
            )
            self.personal_card.configure(border_color=COLORS["danger"])

        ok_users = [u for u, v in st.shortcuts.items() if v == "ok"]
        if st.shortcuts_ok:
            self.pd_lnk_pill.configure_pill(
                f"● Ярлыки: {', '.join(ok_users)}", COLORS["success_soft"], COLORS["success_text"]
            )
        else:
            self.pd_lnk_pill.configure_pill(
                "● Ярлыки: не все созданы", COLORS["offline_soft"], COLORS["offline_text"]
            )

    def _apply_personal_disk(self) -> None:
        if self._busy:
            return
        personal_dir = self._personal_disk_path()
        self._set_busy(True, f"Настройка личного Яндекс Диска ({personal_dir})...")
        self.status_lbl.configure(text_color=COLORS["accent_text"])
        self.progress.set(0.15)

        def on_progress(text: str, frac: float) -> None:
            self.after(0, lambda: (self.status_lbl.configure(text=text), self.progress.set(frac)))

        def worker() -> None:
            try:
                logs, status = setup_personal_disk_all(personal_dir, on_progress=on_progress)
                self.after(
                    0,
                    lambda: (
                        self.update_personal_disk_status(status),
                        self._on_shortcuts_done("Личный Яндекс Диск настроен (Boss-X / Boss-Y)", logs),
                    ),
                )
            except Exception as exc:
                self.after(0, lambda: self._on_apply_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_refresh_done(
        self,
        employees: list[EmployeeInfo],
        chosen_user: str,
        folders: list[FolderNode],
        perms: dict[str, str],
        folder_err: str | None,
    ) -> None:
        self._employees = employees
        self._selected_user = chosen_user
        self._folders = folders
        self._original_perms = dict(perms)
        self._pending_perms = dict(perms)

        if employees:
            names = [e.username for e in employees]
            self.user_menu.configure(values=names)
            self.user_menu.set(chosen_user)
        else:
            self.user_menu.configure(values=["Нет сотрудников"])
            self.user_menu.set("Нет сотрудников")

        self._set_busy(False)
        self.progress.set(0)
        self._update_apply_button_label()

        if folder_err:
            self.status_lbl.configure(text=folder_err, text_color=COLORS["warning_text"])
            self._render_empty(folder_err)
        elif not employees:
            msg = "Нет локальных сотрудников (без прав администратора) для настройки доступа."
            self.status_lbl.configure(text=msg, text_color=COLORS["text_secondary"])
            self._render_empty(msg)
        else:
            self.status_lbl.configure(
                text=f"Сотрудник: {chosen_user}  ·  Папок 1-го уровня: {len(folders)}",
                text_color=COLORS["text_secondary"],
            )
            self._render_folders()

    def _on_refresh_error(self, err: str) -> None:
        self._set_busy(False, f"Ошибка: {err}")
        self.progress.set(0)
        show_message_modal(self.winfo_toplevel(), "Ошибка загрузки Яндекс Диска", err, "error")

    def _on_user_selected(self, username: str) -> None:
        if self._busy or not username or username == "Нет сотрудников":
            return
        self._selected_user = username
        if not self._folders:
            return

        self._set_busy(True, f"Чтение текущих прав NTFS для «{username}»...")
        self.progress.set(0.35)

        all_paths = [n.key for n in self._all_folder_nodes()]

        def worker() -> None:
            try:
                perms = read_user_permissions(username, all_paths)
                self.after(0, lambda: self._on_user_perms_loaded(username, perms))
            except Exception as exc:
                self.after(0, lambda: self._on_refresh_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_user_perms_loaded(self, username: str, perms: dict[str, str]) -> None:
        self._original_perms = dict(perms)
        self._pending_perms = dict(perms)
        self._set_busy(
            False,
            f"Сотрудник: {username}  ·  Папок 1-го уровня: {len(self._folders)}",
        )
        self.status_lbl.configure(text_color=COLORS["text_secondary"])
        self.progress.set(0)
        self._update_apply_button_label()
        self._render_folders()

    def _toggle_expand(self, folder_key: str) -> None:
        if folder_key in self._expanded_keys:
            self._expanded_keys.remove(folder_key)
        else:
            self._expanded_keys.add(folder_key)
        self._render_folders()

    def _on_perm_changed(self, node: FolderNode, new_perm: str) -> None:
        self._pending_perms[node.key] = new_perm
        self._update_apply_button_label()

    def _changed_nodes(self) -> list[tuple[FolderNode, str]]:
        changed: list[tuple[FolderNode, str]] = []
        for node in self._all_folder_nodes():
            orig = self._original_perms.get(node.key, PERM_NONE)
            curr = self._pending_perms.get(node.key, PERM_NONE)
            if curr != orig:
                changed.append((node, curr))
        return changed

    def _update_apply_button_label(self) -> None:
        count = len(self._changed_nodes())
        if count > 0:
            self.apply_btn.configure(text=f"✓ Применить права ({count})")
        else:
            self.apply_btn.configure(text="✓ Применить права")

    def _render_empty(self, message: str) -> None:
        for child in self.scroll.winfo_children():
            child.destroy()

        card = ctk.CTkFrame(
            self.scroll,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=14,
        )
        card.pack(fill="x", padx=6, pady=10)
        ctk.CTkLabel(
            card,
            text=message,
            font=FONTS["body"],
            text_color=COLORS["text_secondary"],
            wraplength=640,
            justify="center",
        ).pack(padx=24, pady=34)

    def _render_folders(self) -> None:
        for child in self.scroll.winfo_children():
            child.destroy()

        if not self._folders:
            self._render_empty(f"В папке {self._root_path()} нет подпапок.")
            return

        for node in self._folders:
            is_expanded = node.key in self._expanded_keys
            curr = self._pending_perms.get(node.key, PERM_NONE)
            orig = self._original_perms.get(node.key, PERM_NONE)

            row = FolderPermRow(
                self.scroll,
                node=node,
                current_perm=curr,
                is_modified=(curr != orig),
                is_expanded=is_expanded,
                on_toggle_expand=self._toggle_expand,
                on_perm_change=self._on_perm_changed,
            )
            row.pack(fill="x", padx=6, pady=4)

            if is_expanded and node.children:
                for sub in node.children:
                    sub_curr = self._pending_perms.get(sub.key, PERM_NONE)
                    sub_orig = self._original_perms.get(sub.key, PERM_NONE)
                    sub_row = FolderPermRow(
                        self.scroll,
                        node=sub,
                        current_perm=sub_curr,
                        is_modified=(sub_curr != sub_orig),
                        is_expanded=False,
                        on_toggle_expand=None,
                        on_perm_change=self._on_perm_changed,
                    )
                    sub_row.pack(fill="x", padx=(34, 6), pady=3)

    def _apply_changes(self) -> None:
        if self._busy:
            return
        if not self._selected_user or self._selected_user == "Нет сотрудников":
            show_message_modal(
                self.winfo_toplevel(),
                "Сотрудник не выбран",
                "Выберите сотрудника из списка, чтобы применить права доступа.",
                "warning",
            )
            return

        changes = self._changed_nodes()
        if not changes:
            self.toast.show("Нет изменённых прав для применения", "info")
            return

        username = self._selected_user
        root_dir = self._root_path()
        personal_dir = self._personal_disk_path()
        owner_name = self._owner_account()
        manage_shortcuts = bool(self.shortcuts_var.get())

        self._set_busy(True, f"Применение прав для «{username}»...")
        self.status_lbl.configure(text_color=COLORS["accent_text"])
        self.progress.set(0.05)

        def on_progress(text: str, frac: float) -> None:
            self.after(
                0,
                lambda: (
                    self.status_lbl.configure(text=text),
                    self.progress.set(frac),
                ),
            )

        def worker() -> None:
            try:
                logs, fresh_perms = apply_user_permissions_batch(
                    root_folder=root_dir,
                    username=username,
                    changes=changes,
                    folders=self._folders,
                    manage_shortcuts=manage_shortcuts,
                    owner=owner_name,
                    personal_disk_path=personal_dir,
                    on_progress=on_progress,
                )
                self.after(0, lambda: self._on_apply_success(username, logs, fresh_perms))
            except Exception as exc:
                self.after(0, lambda: self._on_apply_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _repair_owner_rights(self) -> None:
        """Restore explicit Full Control for the Yandex.Disk owner across C:\\Yandex.Disk."""
        if self._busy:
            return

        root_dir = self._root_path()
        owner_name = self._owner_account()
        self._set_busy(True, f"Восстановление прав владельца «{owner_name}»...")
        self.status_lbl.configure(text_color=COLORS["accent_text"])
        self.progress.set(0.1)

        def on_progress(text: str, frac: float) -> None:
            self.after(
                0,
                lambda: (
                    self.status_lbl.configure(text=text),
                    self.progress.set(frac),
                ),
            )

        def worker() -> None:
            try:
                logs = repair_owner_permissions(
                    root_folder=root_dir,
                    owner=owner_name,
                    on_progress=on_progress,
                )
                self.after(
                    0,
                    lambda: self._on_shortcuts_done(
                        f"Права владельца «{owner_name}» восстановлены", logs
                    ),
                )
            except Exception as exc:
                self.after(0, lambda: self._on_apply_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _sync_selected_shortcuts(self) -> None:
        """Rebuild shortcut folder for the currently selected employee from real NTFS ACLs."""
        if self._busy:
            return
        if not self._selected_user or self._selected_user == "Нет сотрудников":
            show_message_modal(
                self.winfo_toplevel(),
                "Сотрудник не выбран",
                "Выберите сотрудника из списка, чтобы обновить его ярлыки.",
                "warning",
            )
            return

        username = self._selected_user
        root_dir = self._root_path()
        self._set_busy(True, f"Синхронизация ярлыков для «{username}»...")
        self.status_lbl.configure(text_color=COLORS["accent_text"])
        self.progress.set(0.3)

        def worker() -> None:
            try:
                folders = self._folders or scan_yandex_folders(
                    root_dir, exclude_personal_path=self._personal_disk_path()
                )
                logs = sync_user_shortcuts_folder(username, folders)
                self.after(0, lambda: self._on_shortcuts_done(f"Ярлыки обновлены — {username}", logs))
            except Exception as exc:
                self.after(0, lambda: self._on_apply_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _sync_all_shortcuts(self) -> None:
        """Synchronize shortcut folders for all non-admin employees in one click."""
        if self._busy:
            return

        root_dir = self._root_path()
        personal_dir = self._personal_disk_path()
        self._set_busy(True, "Обновление ярлыков для всех сотрудников...")
        self.status_lbl.configure(text_color=COLORS["accent_text"])
        self.progress.set(0.05)

        def on_progress(text: str, frac: float) -> None:
            self.after(
                0,
                lambda: (
                    self.status_lbl.configure(text=text),
                    self.progress.set(frac),
                ),
            )

        def worker() -> None:
            try:
                logs = sync_all_employees_shortcuts(
                    root_dir,
                    exclude_personal_path=personal_dir,
                    on_progress=on_progress,
                )
                self.after(0, lambda: self._on_shortcuts_done("Ярлыки обновлены для всех сотрудников", logs))
            except Exception as exc:
                self.after(0, lambda: self._on_apply_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_shortcuts_done(self, title: str, logs: list[str]) -> None:
        self._set_busy(False, title)
        self.status_lbl.configure(text_color=COLORS["success_text"])
        self.progress.set(1.0)
        self.toast.show(title, "success")
        show_message_modal(
            self.winfo_toplevel(),
            title,
            "\n".join(logs),
            "success",
        )

    def _on_apply_success(
        self,
        username: str,
        logs: list[str],
        fresh_perms: dict[str, str],
    ) -> None:
        self._original_perms = dict(fresh_perms)
        self._pending_perms = dict(fresh_perms)
        self._set_busy(
            False,
            f"Права для «{username}» успешно применены ({len(logs)} действий).",
        )
        self.status_lbl.configure(text_color=COLORS["success_text"])
        self.progress.set(1.0)
        self._update_apply_button_label()
        self._render_folders()

        self.toast.show(f"Права Яндекс Диска для «{username}» обновлены", "success")
        show_message_modal(
            self.winfo_toplevel(),
            f"Права применены — {username}",
            "\n".join(logs),
            "success",
        )

    def _on_apply_error(self, err: str) -> None:
        self._set_busy(False, f"Ошибка применения прав: {err}")
        self.status_lbl.configure(text_color=COLORS["danger_text"])
        self.progress.set(0)
        show_message_modal(self.winfo_toplevel(), "Ошибка применения прав NTFS", err, "error")
