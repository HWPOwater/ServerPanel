"""Configuration, persistent ProgramData storage, migration, and logging for ServerPanel."""

from __future__ import annotations

from datetime import datetime
import json
import os
import shutil
import sys
import threading
from pathlib import Path
from typing import Any

_LOG_LOCK = threading.Lock()


def get_base_dir() -> Path:
    """Return the installation directory where ServerPanel.exe (or main.py) resides."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def get_data_dir() -> Path:
    """
    Return persistent data directory in %ProgramData%\\ServerPanel.
    All configs, logs, and Employees files live here so the program installation folder
    only holds binaries and can be cleanly wiped on every update.
    """
    program_data = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    data_dir = Path(program_data) / "ServerPanel"
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
    except Exception:
        # Fallback to %APPDATA%\ServerPanel if ProgramData is not writable
        appdata = os.environ.get("APPDATA") or str(Path.home())
        data_dir = Path(appdata) / "ServerPanel"
        data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def get_log_path() -> Path:
    """Return path to ServerPanel.log stored in %ProgramData%\\ServerPanel."""
    return get_data_dir() / "ServerPanel.log"


def log_operation(message: str, level: str = "INFO") -> None:
    """Append a timestamped UTF-8 entry to ServerPanel.log (thread-safe, never raises)."""
    try:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] [{level}] {message}\n"
        with _LOG_LOCK:
            with get_log_path().open("a", encoding="utf-8") as fh:
                fh.write(line)
    except Exception:
        pass


def get_resource_path(relative_path: str) -> Path:
    """Return path to bundled read-only resources (PyInstaller _MEIPASS or source dir)."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / relative_path  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent / relative_path


DEFAULT_CONFIG: dict[str, Any] = {
    "router_ip": "192.168.1.1",
    "router_login": "admin",
    "router_password": "",
    "wg_interface_name": "keenetic_server",
    "wg_endpoint": "greymebelarz.keenetic.pro:51820",
    "wg_server_public_key": "",
    "wg_subnet_prefix": "10.8.0.",
    "server_ip": "192.168.1.110",
    "shared_folder": r"C:\Shared",
    "yandex_disk_folder": r"C:\Yandex.Disk",
    "yandex_disk_owner": "Boss-X",
    "personal_disk_path": r"C:\Yandex.Disk-Personal",
    "personal_disk_check_on_startup": True,
}


def migrate_legacy_data(base_dir: Path, data_dir: Path) -> None:
    """
    One-time seamless migration of config.json and Employees/ from the old install folder
    into %ProgramData%\\ServerPanel so existing settings and employee files are never lost.
    """
    try:
        if base_dir.resolve() == data_dir.resolve():
            return
    except Exception:
        return

    # 1. Migrate config.json if not yet present in ProgramData
    legacy_cfg = base_dir / "config.json"
    target_cfg = data_dir / "config.json"
    if legacy_cfg.is_file() and not target_cfg.exists():
        try:
            shutil.copy2(legacy_cfg, target_cfg)
            log_operation(f"Миграция config.json из {legacy_cfg} в {target_cfg}")
        except Exception as exc:
            log_operation(f"Ошибка миграции config.json: {exc}", level="WARNING")

    # 2. Migrate Employees/ folder if present in old install dir
    legacy_emp = base_dir / "Employees"
    target_emp = data_dir / "Employees"
    if legacy_emp.is_dir():
        try:
            target_emp.mkdir(parents=True, exist_ok=True)
            for item in legacy_emp.iterdir():
                dest = target_emp / item.name
                if item.is_dir():
                    if not dest.exists():
                        shutil.copytree(item, dest)
                elif item.is_file() and not dest.exists():
                    shutil.copy2(item, dest)
            log_operation(f"Миграция папки Employees в {target_emp}")
        except Exception as exc:
            log_operation(f"Ошибка миграции Employees: {exc}", level="WARNING")


class ConfigManager:
    """Thread-safe loader and saver for config.json stored in %ProgramData%\\ServerPanel."""

    def __init__(self, config_path: Path | None = None) -> None:
        self._lock = threading.RLock()
        self.base_dir = get_base_dir()
        self.data_dir = get_data_dir()

        if config_path is None:
            migrate_legacy_data(self.base_dir, self.data_dir)
            self.config_path = self.data_dir / "config.json"
        else:
            self.config_path = config_path

        self.employees_dir = self.data_dir / "Employees"
        self._data: dict[str, Any] = dict(DEFAULT_CONFIG)
        self.load()

    def load(self) -> dict[str, Any]:
        with self._lock:
            merged = dict(DEFAULT_CONFIG)
            if self.config_path.exists():
                try:
                    raw = json.loads(self.config_path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        merged.update(raw)
                except Exception:
                    pass
            else:
                self._data = merged
                self.save()
                return dict(self._data)
            self._data = merged
            return dict(self._data)

    def save(self, updates: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            if updates:
                self._data.update(updates)
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(
                json.dumps(self._data, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            return dict(self._data)

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._data.get(key, default)

    def all(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data)

    def get_employee_dir(self, username: str) -> Path:
        return self.employees_dir / username
