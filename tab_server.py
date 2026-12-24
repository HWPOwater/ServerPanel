"""Tab 2: Real-time server resource monitoring and service quick actions."""

from __future__ import annotations

import threading

import customtkinter as ctk

from config_manager import ConfigManager
from ui_components import StatusPill, ToastManager, show_confirm_modal, show_message_modal
from ui_theme import COLORS, FONTS, metric_color
from windows_manager import ServerMetrics, get_server_metrics, open_folder, restart_happ


class MetricCard(ctk.CTkFrame):
    """Sleek KPI metric card with headline value, subtitle, and colored progress bar."""

    def __init__(self, master, title: str, show_bar: bool = True) -> None:
        super().__init__(
            master,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=14,
        )
        self.show_bar = show_bar

        ctk.CTkLabel(
            self,
            text=title,
            font=FONTS["kpi_label"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(fill="x", padx=20, pady=(18, 6))

        self.value_lbl = ctk.CTkLabel(
            self,
            text="—",
            font=FONTS["kpi_value"],
            text_color=COLORS["text_primary"],
            anchor="w",
        )
        self.value_lbl.pack(fill="x", padx=20)

        self.sub_lbl = ctk.CTkLabel(
            self,
            text="Загрузка...",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
            anchor="w",
        )
        self.sub_lbl.pack(fill="x", padx=20, pady=(4, 12))

        self.bar: ctk.CTkProgressBar | None = None
        if show_bar:
            self.bar = ctk.CTkProgressBar(
                self,
                height=8,
                corner_radius=4,
                fg_color=COLORS["bg_input"],
                progress_color=COLORS["accent"],
            )
            self.bar.set(0)
            self.bar.pack(fill="x", padx=20, pady=(0, 18))
        else:
            ctk.CTkFrame(self, fg_color="transparent", height=10).pack()

    def update_metric(self, value_text: str, sub_text: str, percent: float | None = None) -> None:
        self.value_lbl.configure(text=value_text)
        self.sub_lbl.configure(text=sub_text)
        if self.bar is not None and percent is not None:
            clamped = max(0.0, min(100.0, percent))
            self.bar.set(clamped / 100.0)
            self.bar.configure(progress_color=metric_color(clamped))


class ServerTab(ctk.CTkFrame):
    """Server health monitor with background polling every 2.5 seconds."""

    POLL_INTERVAL_MS = 2500

    def __init__(self, master, config: ConfigManager, toast: ToastManager) -> None:
        super().__init__(master, fg_color="transparent")
        self.config = config
        self.toast = toast
        self._running = True
        self._polling = False
        self._after_id: str | None = None

        # Header
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=28, pady=(24, 16))

        ctk.CTkLabel(
            header,
            text="Состояние сервера",
            font=FONTS["page_title"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        ctk.CTkLabel(
            header,
            text="Показатели ресурсов и ключевых служб обновляются автоматически каждые 2–3 секунды.",
            font=FONTS["page_sub"],
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(2, 0))

        # Scrollable body so all cards fit cleanly on any DPI / screen height
        body = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color=COLORS["bg_elevated"],
            scrollbar_button_hover_color=COLORS["border_strong"],
        )
        body.pack(fill="both", expand=True, padx=22, pady=(0, 14))

        # 2x2 KPI Grid
        grid = ctk.CTkFrame(body, fg_color="transparent")
        grid.pack(fill="x", padx=6, pady=(0, 14))
        grid.grid_columnconfigure(0, weight=1, uniform="kpi")
        grid.grid_columnconfigure(1, weight=1, uniform="kpi")

        self.cpu_card = MetricCard(grid, "ЗАГРУЗКА CPU", show_bar=True)
        self.cpu_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=(0, 12))

        self.ram_card = MetricCard(grid, "ОПЕРАТИВНАЯ ПАМЯТЬ (RAM)", show_bar=True)
        self.ram_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0), pady=(0, 12))

        self.disk_card = MetricCard(grid, "ДИСК C:", show_bar=True)
        self.disk_card.grid(row=1, column=0, sticky="nsew", padx=(0, 8))

        self.sessions_card = MetricCard(grid, "АКТИВНЫЕ RDP-СЕССИИ", show_bar=False)
        self.sessions_card.grid(row=1, column=1, sticky="nsew", padx=(8, 0))

        # Services & Quick Actions card
        svc_card = ctk.CTkFrame(
            body,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=14,
        )
        svc_card.pack(fill="x", padx=6, pady=(0, 12))

        ctk.CTkLabel(
            svc_card,
            text="Службы и быстрые действия",
            font=FONTS["section_title"],
            text_color=COLORS["text_primary"],
            anchor="w",
        ).pack(fill="x", padx=22, pady=(18, 12))

        # Row 1: TermService
        row_rdp = ctk.CTkFrame(svc_card, fg_color="transparent")
        row_rdp.pack(fill="x", padx=22, pady=8)

        rdp_left = ctk.CTkFrame(row_rdp, fg_color="transparent")
        rdp_left.pack(side="left")
        ctk.CTkLabel(
            rdp_left,
            text="Служба удалённых рабочих столов (TermService)",
            font=FONTS["body_bold"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            rdp_left,
            text="Обеспечивает многопользовательские RDP-подключения сотрудников",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
        ).pack(anchor="w")

        self.rdp_pill = StatusPill(
            row_rdp,
            text="● Проверка...",
            fg_color=COLORS["offline_soft"],
            text_color=COLORS["offline_text"],
        )
        self.rdp_pill.pack(side="right")

        ctk.CTkFrame(svc_card, height=1, fg_color=COLORS["border"]).pack(fill="x", padx=22, pady=6)

        # Row 2: Happ VPN
        row_happ = ctk.CTkFrame(svc_card, fg_color="transparent")
        row_happ.pack(fill="x", padx=22, pady=8)

        happ_left = ctk.CTkFrame(row_happ, fg_color="transparent")
        happ_left.pack(side="left")
        ctk.CTkLabel(
            happ_left,
            text="VPN-клиент на сервере (Happ.exe)",
            font=FONTS["body_bold"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            happ_left,
            text="Режим TUN · Автозапуск через задачу планировщика Happ-AutoStart",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
        ).pack(anchor="w")

        happ_right = ctk.CTkFrame(row_happ, fg_color="transparent")
        happ_right.pack(side="right")

        self.happ_pill = StatusPill(
            happ_right,
            text="● Проверка...",
            fg_color=COLORS["offline_soft"],
            text_color=COLORS["offline_text"],
        )
        self.happ_pill.pack(side="left", padx=(0, 12))

        self.restart_happ_btn = ctk.CTkButton(
            happ_right,
            text="↻ Перезапустить Happ",
            width=175,
            height=36,
            corner_radius=9,
            fg_color=COLORS["bg_elevated"],
            hover_color=COLORS["bg_elevated_hover"],
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=self._confirm_restart_happ,
        )
        self.restart_happ_btn.pack(side="left")

        ctk.CTkFrame(svc_card, height=1, fg_color=COLORS["border"]).pack(fill="x", padx=22, pady=6)

        # Row 3: Shared Folder
        row_shared = ctk.CTkFrame(svc_card, fg_color="transparent")
        row_shared.pack(fill="x", padx=22, pady=(8, 18))

        shared_left = ctk.CTkFrame(row_shared, fg_color="transparent")
        shared_left.pack(side="left")
        ctk.CTkLabel(
            shared_left,
            text="Общая папка компании",
            font=FONTS["body_bold"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")
        self.shared_path_lbl = ctk.CTkLabel(
            shared_left,
            text=str(self.config.get("shared_folder", r"C:\Shared")),
            font=FONTS["mono"],
            text_color=COLORS["text_secondary"],
        )
        self.shared_path_lbl.pack(anchor="w")

        ctk.CTkButton(
            row_shared,
            text="📁 Открыть общую папку",
            width=190,
            height=36,
            corner_radius=9,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#FFFFFF",
            font=FONTS["small_bold"],
            command=self._open_shared_folder,
        ).pack(side="right")

        # Start background polling
        self._schedule_poll(delay_ms=100)

    def stop(self) -> None:
        self._running = False
        if self._after_id is not None:
            try:
                self.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None

    def _schedule_poll(self, delay_ms: int = POLL_INTERVAL_MS) -> None:
        if not self._running:
            return
        self._after_id = self.after(delay_ms, self._poll_once)

    def _poll_once(self) -> None:
        if not self._running or self._polling:
            return
        self._polling = True

        def worker() -> None:
            try:
                metrics = get_server_metrics()
                if self._running:
                    self.after(0, lambda: self._apply_metrics(metrics))
            except Exception:
                pass
            finally:
                self._polling = False
                if self._running:
                    self.after(0, lambda: self._schedule_poll(self.POLL_INTERVAL_MS))

        threading.Thread(target=worker, daemon=True).start()

    def _apply_metrics(self, m: ServerMetrics) -> None:
        if not self._running:
            return

        self.shared_path_lbl.configure(text=str(self.config.get("shared_folder", r"C:\Shared")))

        self.cpu_card.update_metric(
            f"{m.cpu_percent:.0f}%",
            "Нагрузка процессора в реальном времени",
            m.cpu_percent,
        )
        self.ram_card.update_metric(
            f"{m.ram_percent:.0f}%",
            f"Занято {m.ram_used_gb:.1f} ГБ из {m.ram_total_gb:.1f} ГБ",
            m.ram_percent,
        )
        self.disk_card.update_metric(
            f"{m.disk_free_gb:.1f} ГБ",
            f"Свободно из {m.disk_total_gb:.0f} ГБ (занято {m.disk_used_percent:.0f}%)",
            m.disk_used_percent,
        )
        self.sessions_card.update_metric(
            str(m.active_rdp_sessions),
            "Подключённых пользователей прямо сейчас",
            None,
        )

        if m.rdp_service_running:
            self.rdp_pill.configure_pill(
                "● Работает", COLORS["success_soft"], COLORS["success_text"]
            )
        else:
            self.rdp_pill.configure_pill(
                "● Остановлена", COLORS["danger_soft"], COLORS["danger_text"]
            )

        if m.happ_running:
            self.happ_pill.configure_pill(
                "● Запущен", COLORS["success_soft"], COLORS["success_text"]
            )
        else:
            self.happ_pill.configure_pill(
                "● Не запущен", COLORS["danger_soft"], COLORS["danger_text"]
            )

    def _confirm_restart_happ(self) -> None:
        def do_restart() -> None:
            self.restart_happ_btn.configure(state="disabled", text="Перезапуск...")

            def worker() -> None:
                try:
                    restart_happ()
                    self.after(
                        0,
                        lambda: (
                            self.restart_happ_btn.configure(
                                state="normal", text="↻ Перезапустить Happ"
                            ),
                            self.toast.show("Задача Happ-AutoStart успешно запущена", "success"),
                        ),
                    )
                except Exception as exc:
                    self.after(
                        0,
                        lambda: (
                            self.restart_happ_btn.configure(
                                state="normal", text="↻ Перезапустить Happ"
                            ),
                            show_message_modal(
                                self.winfo_toplevel(), "Ошибка перезапуска Happ", str(exc), "error"
                            ),
                        ),
                    )

            threading.Thread(target=worker, daemon=True).start()

        show_confirm_modal(
            self.winfo_toplevel(),
            title="Перезапустить Happ?",
            message="Процесс Happ.exe будет завершён и заново запущен через задачу планировщика «Happ-AutoStart».",
            confirm_text="Перезапустить",
            danger=False,
            on_confirm=do_restart,
        )

    def _open_shared_folder(self) -> None:
        folder = str(self.config.get("shared_folder") or r"C:\Shared")
        try:
            open_folder(folder, create_if_missing=False)
        except Exception as exc:
            show_message_modal(
                self.winfo_toplevel(), "Не удалось открыть общую папку", str(exc), "error"
            )
