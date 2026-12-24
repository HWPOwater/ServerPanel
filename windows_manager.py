"""Windows system, RDP session, local user, and server metrics management."""

from __future__ import annotations

import base64
import ctypes
import getpass
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

EXCLUDED_ACCOUNTS = {
    "administrator",
    "администратор",
    "guest",
    "гость",
    "defaultaccount",
    "wdagutilityaccount",
    "defaultuser0",
}

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,19}$")


class WindowsSystemError(Exception):
    """Raised when a Windows management command fails."""


@dataclass
class EmployeeInfo:
    username: str
    enabled: bool
    is_admin: bool
    is_online: bool
    session_id: int | None
    session_name: str
    is_current_user: bool


@dataclass
class ServerMetrics:
    cpu_percent: float
    ram_used_gb: float
    ram_total_gb: float
    ram_percent: float
    disk_free_gb: float
    disk_total_gb: float
    disk_used_percent: float
    active_rdp_sessions: int
    rdp_service_running: bool
    happ_running: bool


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_current_username() -> str:
    """Return current Windows username."""
    return os.environ.get("USERNAME") or getpass.getuser()


def _get_oem_encoding() -> str:
    try:
        cp = ctypes.windll.kernel32.GetOEMCP()
        return f"cp{cp}" if cp else "cp866"
    except Exception:
        return "cp866"


def _run_hidden(
    args: list[str],
    timeout: float = 20.0,
    encoding: str | None = None,
) -> subprocess.CompletedProcess[str]:
    enc = encoding or _get_oem_encoding()
    try:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding=enc,
            errors="replace",
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError as exc:
        raise WindowsSystemError(f"Системная утилита не найдена: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise WindowsSystemError(
            f"Превышено время ожидания выполнения команды: {args[0]}"
        ) from exc


def _run_powershell(script: str, timeout: float = 25.0) -> str:
    """Run a PowerShell script silently using UTF-16LE EncodedCommand."""
    wrapped = (
        "$ErrorActionPreference = 'Stop'\n"
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "$OutputEncoding = [System.Text.Encoding]::UTF8\n"
        + script
    )
    encoded = base64.b64encode(wrapped.encode("utf-16le")).decode("ascii")
    proc = _run_hidden(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            encoded,
        ],
        timeout=timeout,
        encoding="utf-8",
    )
    if proc.returncode != 0:
        err_msg = (proc.stderr or proc.stdout or "").strip()
        # Clean up verbose PowerShell CLIXML noise if present
        if err_msg.startswith("#< CLIXML"):
            err_msg = re.sub(r"<[^>]+>", " ", err_msg)
            err_msg = re.sub(r"\s+", " ", err_msg).strip()
        raise WindowsSystemError(err_msg or f"Ошибка PowerShell (код {proc.returncode}).")
    return proc.stdout.strip()


def _ps_quote(value: str) -> str:
    """Safely single-quote a string for PowerShell."""
    return "'" + value.replace("'", "''") + "'"


def get_active_sessions() -> dict[str, tuple[int, str]]:
    """
    Parse `qwinsta` output and return mapping:
    username_lower -> (session_id, session_name) for active sessions.
    Works on both English and Russian Windows locales.
    """
    sessions: dict[str, tuple[int, str]] = {}
    try:
        proc = _run_hidden(["qwinsta"], timeout=10.0)
    except WindowsSystemError:
        return sessions

    if proc.returncode != 0 or not proc.stdout:
        return sessions

    active_markers = {"active", "активно"}
    lines = proc.stdout.splitlines()

    for line in lines[1:]:
        cleaned = line.lstrip(">").strip()
        if not cleaned:
            continue
        parts = cleaned.split()
        # Typical qwinsta active line:
        #   rdp-tcp#1   Diz-1   2   Active   rdpwd
        #   console     Boss-X  1   Active
        # Disconnected line has no session name:
        #   Diz-2       3       Disc
        if len(parts) < 4:
            continue

        # Find the numeric session ID token and check if next token is Active/Активно
        for idx in range(2, len(parts) - 1):
            if parts[idx].isdigit() and parts[idx + 1].lower() in active_markers:
                session_id = int(parts[idx])
                session_name = parts[0]
                username = parts[idx - 1]
                if username and not username.isdigit():
                    sessions[username.lower()] = (session_id, session_name)
                break

    return sessions


def get_active_rdp_session_count() -> int:
    """Return number of currently active user sessions (RDP / multi-session)."""
    sessions = get_active_sessions()
    # Count active RDP sessions (or all active sessions if running in console/RDSH)
    rdp_only = sum(
        1 for _, sname in sessions.values() if sname.lower().startswith("rdp")
    )
    return rdp_only if rdp_only > 0 else len(sessions)


def get_local_users() -> list[EmployeeInfo]:
    """Fetch local Windows users, their Admin status, and live RDP session info."""
    ps_script = r"""
$adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$adminGroupName = $adminSid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
$adminMembers = @()
try {
    $adminMembers = @(Get-LocalGroupMember -Name $adminGroupName -ErrorAction SilentlyContinue | ForEach-Object {
        $_.Name.Split('\')[-1].ToLower()
    })
} catch {}

$users = @(Get-LocalUser | ForEach-Object {
    [PSCustomObject]@{
        Name    = $_.Name
        Enabled = [bool]$_.Enabled
        IsAdmin = ($adminMembers -contains $_.Name.ToLower())
    }
})
$users | ConvertTo-Json -Compress
"""
    raw = _run_powershell(ps_script)
    if not raw:
        return []

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise WindowsSystemError(f"Не удалось разобрать список пользователей: {exc}") from exc

    if isinstance(parsed, dict):
        parsed = [parsed]

    active_sessions = get_active_sessions()
    current_user_lower = get_current_username().lower()

    employees: list[EmployeeInfo] = []
    for item in parsed:
        name = str(item.get("Name") or "").strip()
        if not name or name.lower() in EXCLUDED_ACCOUNTS:
            continue
        enabled = bool(item.get("Enabled", True))
        admin_flag = bool(item.get("IsAdmin", False))
        sess = active_sessions.get(name.lower())
        employees.append(
            EmployeeInfo(
                username=name,
                enabled=enabled,
                is_admin=admin_flag,
                is_online=bool(sess is not None and enabled),
                session_id=sess[0] if sess else None,
                session_name=sess[1] if sess else "",
                is_current_user=(name.lower() == current_user_lower),
            )
        )

    # Sort: Online first, then Offline, then Blocked; within group Admins first, then name
    def _sort_key(emp: EmployeeInfo) -> tuple[int, int, str]:
        status_rank = 0 if emp.is_online else (1 if emp.enabled else 2)
        role_rank = 0 if emp.is_admin else 1
        return (status_rank, role_rank, emp.username.lower())

    employees.sort(key=_sort_key)
    return employees


def shadow_view(session_id: int) -> None:
    """Launch silent Shadow RDP in view-only mode."""
    subprocess.Popen(
        ["mstsc.exe", f"/shadow:{session_id}", "/noConsentPrompt"],
        creationflags=CREATE_NO_WINDOW,
    )


def shadow_control(session_id: int) -> None:
    """Launch silent Shadow RDP with mouse/keyboard control."""
    subprocess.Popen(
        ["mstsc.exe", f"/shadow:{session_id}", "/control", "/noConsentPrompt"],
        creationflags=CREATE_NO_WINDOW,
    )


def logoff_session(session_id: int) -> None:
    """Force logoff an active RDP session."""
    proc = _run_hidden(["logoff", str(session_id)], timeout=15.0)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        raise WindowsSystemError(
            f"Не удалось завершить сессию #{session_id}. {msg}".strip()
        )


def set_user_enabled(username: str, enabled: bool) -> None:
    """Enable or disable a local Windows account (blocks self-lockout)."""
    if not enabled and username.lower() == get_current_username().lower():
        raise WindowsSystemError(
            f"Нельзя заблокировать текущего пользователя ({username}), "
            "из-под которого запущена программа."
        )
    cmd = "Enable-LocalUser" if enabled else "Disable-LocalUser"
    _run_powershell(f"{cmd} -Name {_ps_quote(username)}")


def change_user_password(username: str, new_password: str) -> None:
    """Change password for a local Windows account."""
    if not new_password:
        raise WindowsSystemError("Пароль не может быть пустым.")
    script = (
        f"$sec = ConvertTo-SecureString {_ps_quote(new_password)} -AsPlainText -Force\n"
        f"Set-LocalUser -Name {_ps_quote(username)} -Password $sec\n"
    )
    _run_powershell(script)


def validate_username(username: str, existing_usernames: list[str] | None = None) -> str | None:
    """Validate login against TZ rules (Latin, digits, hyphen, unique). Returns error or None."""
    clean = username.strip()
    if not clean:
        return "Введите логин сотрудника."
    if len(clean) > 20:
        return "Логин не должен превышать 20 символов (ограничение Windows)."
    if not USERNAME_RE.match(clean):
        return "Логин может содержать только латинские буквы, цифры и дефис (начинаться с буквы или цифры)."
    if clean.lower() in EXCLUDED_ACCOUNTS:
        return "Этот логин зарезервирован системой Windows."
    if existing_usernames:
        if any(u.lower() == clean.lower() for u in existing_usernames):
            return f"Пользователь с логином «{clean}» уже существует."
    return None


def create_employee_user(
    username: str,
    password: str,
    is_admin_role: bool,
    shared_folder: str,
) -> list[str]:
    """
    Create local Windows user, add to Remote Desktop Users (and Administrators if admin),
    and grant Modify permissions on shared_folder via icacls.
    Returns list of non-fatal warning strings (if any).
    """
    warnings: list[str] = []

    err = validate_username(username)
    if err:
        raise WindowsSystemError(err)
    if not password:
        raise WindowsSystemError("Введите пароль для нового сотрудника.")

    admin_block = ""
    if is_admin_role:
        admin_block = r"""
$adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$adminGroup = $adminSid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
Add-LocalGroupMember -Group $adminGroup -Member $userName
"""

    script = f"""
$userName = {_ps_quote(username)}
$secPass  = ConvertTo-SecureString {_ps_quote(password)} -AsPlainText -Force

if (Get-LocalUser -Name $userName -ErrorAction SilentlyContinue) {{
    throw "Пользователь '$userName' уже существует в Windows."
}}

New-LocalUser -Name $userName -Password $secPass -PasswordNeverExpires -UserMayNotChangePassword | Out-Null

$rdpSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-555')
$rdpGroup = $rdpSid.Translate([System.Security.Principal.NTAccount]).Value.Split('\\')[-1]
Add-LocalGroupMember -Group $rdpGroup -Member $userName
{admin_block}
"""
    _run_powershell(script, timeout=30.0)

    # Grant Modify rights on shared folder via icacls
    shared_path = Path(shared_folder)
    if shared_folder.strip():
        if not shared_path.exists():
            try:
                shared_path.mkdir(parents=True, exist_ok=True)
            except Exception:
                warnings.append(
                    f"Общая папка {shared_folder} не найдена — права icacls не назначены."
                )
                return warnings

        proc = _run_hidden(
            [
                "icacls",
                str(shared_path),
                "/grant",
                f"{username}:(OI)(CI)M",
                "/T",
                "/C",
            ],
            timeout=30.0,
        )
        if proc.returncode != 0:
            warnings.append(
                f"Пользователь создан, но не удалось выдать права на {shared_folder}."
            )

    return warnings


def get_server_metrics() -> ServerMetrics:
    """Collect CPU, RAM, Disk C:, active RDP sessions, TermService, and Happ.exe status."""
    cpu = psutil.cpu_percent(interval=None)
    vm = psutil.virtual_memory()
    ram_total_gb = vm.total / (1024 ** 3)
    ram_used_gb = vm.used / (1024 ** 3)
    ram_pct = vm.percent

    try:
        disk = psutil.disk_usage("C:\\")
        disk_free_gb = disk.free / (1024 ** 3)
        disk_total_gb = disk.total / (1024 ** 3)
        disk_used_pct = disk.percent
    except Exception:
        disk_free_gb = 0.0
        disk_total_gb = 0.0
        disk_used_pct = 0.0

    rdp_running = False
    try:
        svc = psutil.win_service_get("TermService")
        rdp_running = svc.status().lower() == "running"
    except Exception:
        rdp_running = False

    happ_running = False
    try:
        for proc in psutil.process_iter(["name"]):
            pname = proc.info.get("name")
            if pname and pname.lower() == "happ.exe":
                happ_running = True
                break
    except Exception:
        happ_running = False

    active_sessions = get_active_rdp_session_count()

    return ServerMetrics(
        cpu_percent=cpu,
        ram_used_gb=ram_used_gb,
        ram_total_gb=ram_total_gb,
        ram_percent=ram_pct,
        disk_free_gb=disk_free_gb,
        disk_total_gb=disk_total_gb,
        disk_used_percent=disk_used_pct,
        active_rdp_sessions=active_sessions,
        rdp_service_running=rdp_running,
        happ_running=happ_running,
    )


def restart_happ() -> None:
    """Kill Happ.exe and trigger scheduled task Happ-AutoStart."""
    # Kill existing Happ.exe processes cleanly
    for proc in psutil.process_iter(["name"]):
        try:
            pname = proc.info.get("name")
            if pname and pname.lower() == "happ.exe":
                proc.kill()
        except Exception:
            pass

    # Also invoke taskkill as fallback (ignore exit code if already stopped)
    try:
        _run_hidden(["taskkill", "/F", "/IM", "Happ.exe"], timeout=10.0)
    except WindowsSystemError:
        pass

    proc = _run_hidden(["schtasks", "/run", "/tn", "Happ-AutoStart"], timeout=15.0)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        raise WindowsSystemError(
            f"Не удалось запустить задачу планировщика «Happ-AutoStart». {msg}".strip()
        )


def open_folder(path: Path | str, create_if_missing: bool = False) -> None:
    """Open a folder in Windows Explorer."""
    target = Path(path)
    if create_if_missing:
        target.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        raise WindowsSystemError(f"Папка не найдена: {target}")
    os.startfile(str(target))
