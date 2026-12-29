"""Configuration and path management for ServerPanel."""

from __future__ import annotations

from datetime import datetime
import json
import sys
import threading
from pathlib import Path
from typing import Any

_LOG_LOCK = threading.Lock()


def get_log_path() -> Path:
    """Return path to ServerPanel.log stored next to ServerPanel.exe."""
    return get_base_dir() / "ServerPanel.log"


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


def get_base_dir() -> Path:
    """Return the directory where ServerPanel.exe (or main.py) resides."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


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


class ConfigManager:
    """Thread-safe loader and saver for config.json."""

    def __init__(self, config_path: Path | None = None) -> None:
        self._lock = threading.RLock()
        self.base_dir = get_base_dir()
        self.config_path = config_path or (self.base_dir / "config.json")
        self.employees_dir = self.base_dir / "Employees"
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
                    # Keep defaults if config.json is corrupted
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
