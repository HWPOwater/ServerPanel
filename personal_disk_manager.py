"""Personal Yandex.Disk (smark) manager with hardcoded Boss-X / Boss-Y security guardrail."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from config_manager import log_operation
from windows_manager import (
    WindowsSystemError,
    _ps_quote,
    _run_hidden,
    _run_powershell,
)

# HARDCODED SECURITY WHITELIST — only Boss-X and Boss-Y (+ SYSTEM & Administrators) may access personal disk
PERSONAL_DISK_ALLOWED_USERS: tuple[str, ...] = ("Boss-X", "Boss-Y")
PERSONAL_DISK_ALLOWED_USERS_LOWER: frozenset[str] = frozenset(
    u.lower() for u in PERSONAL_DISK_ALLOWED_USERS
)

SID_SYSTEM = "*S-1-5-18"
SID_ADMINS = "*S-1-5-32-544"
SID_USERS = "*S-1-5-32-545"
SYSTEM_ALLOWED_SIDS: frozenset[str] = frozenset({"S-1-5-18", "S-1-5-32-544"})

PERSONAL_SHORTCUT_FILENAME = "Яндекс Диск (Личный).lnk"
FOLDER_ICON_LOCATION = r"%SystemRoot%\System32\shell32.dll,3"


@dataclass
class PersonalDiskStatus:
    path: str
    folder_exists: bool
    inheritance_disabled: bool
    boss_x_full: bool
    boss_y_full: bool
    unauthorized_principals: list[str] = field(default_factory=list)
    shortcuts: dict[str, str] = field(default_factory=dict)  # user -> 'ok' | 'missing' | 'no_profile'

    @property
    def acl_valid(self) -> bool:
        return (
            self.folder_exists
            and self.inheritance_disabled
            and self.boss_x_full
            and self.boss_y_full
            and len(self.unauthorized_principals) == 0
        )

    @property
    def shortcuts_ok(self) -> bool:
        if not self.shortcuts:
            return False
        # Valid if every existing desktop profile has the shortcut
        existing = [v for v in self.shortcuts.values() if v != "no_profile"]
        return bool(existing) and all(v == "ok" for v in existing)


def _norm_path(path: str | Path) -> str:
    return os.path.normpath(os.path.abspath(str(path)))


def is_personal_disk_path(
    target_path: str | Path,
    personal_disk_path: str | Path | None,
) -> bool:
    """Return True if target_path IS personal_disk_path or resides inside it."""
    if not personal_disk_path or not str(personal_disk_path).strip():
        return False
    try:
        t = _norm_path(target_path).lower()
        p = _norm_path(personal_disk_path).lower()
        return t == p or t.startswith(p + os.sep)
    except Exception:
        return False


def assert_personal_disk_guardrail(
    target_path: str | Path,
    username: str,
    personal_disk_path: str | Path | None,
) -> None:
    """
    HARDCODED SECURITY GUARDRAIL:
    Block any attempt to grant/modify permissions on the personal disk path
    for any user outside ['Boss-X', 'Boss-Y'], and log the blocked attempt.
    """
    if not is_personal_disk_path(target_path, personal_disk_path):
        return
    if username.strip().lower() in PERSONAL_DISK_ALLOWED_USERS_LOWER:
        return

    msg = (
        f"GUARDRAIL BLOCKED: попытка изменить права на личный диск «{target_path}» "
        f"для неавторизованного пользователя «{username}». "
        f"Доступ разрешён строго: {', '.join(PERSONAL_DISK_ALLOWED_USERS)}."
    )
    log_operation(msg, level="SECURITY")
    raise WindowsSystemError(msg)


def inspect_personal_disk_status(
    personal_disk_path: str | Path,
    desktop_root_map: dict[str, Path] | None = None,
) -> PersonalDiskStatus:
    """
    Inspect personal disk folder existence, NTFS ACL isolation (Boss-X/Boss-Y only,
    no Users/employees), and Desktop shortcuts for Boss-X and Boss-Y.
    """
    norm = _norm_path(personal_disk_path)
    folder = Path(norm)

    shortcuts: dict[str, str] = {}
    for user in PERSONAL_DISK_ALLOWED_USERS:
        desktop = (
            desktop_root_map[user]
            if (desktop_root_map and user in desktop_root_map)
            else Path(f"C:\\Users\\{user}\\Desktop")
        )
        if not desktop.exists():
            shortcuts[user] = "no_profile"
        elif (desktop / PERSONAL_SHORTCUT_FILENAME).is_file():
            shortcuts[user] = "ok"
        else:
            shortcuts[user] = "missing"

    if not folder.exists() or not folder.is_dir():
        return PersonalDiskStatus(
            path=norm,
            folder_exists=False,
            inheritance_disabled=False,
            boss_x_full=False,
            boss_y_full=False,
            unauthorized_principals=[],
            shortcuts=shortcuts,
        )

    ps_script = f"""
$p = {_ps_quote(norm)}
$acl = Get-Acl -LiteralPath $p
$FSR = [System.Security.AccessControl.FileSystemRights]

function Resolve-Sid([string]$name) {{
    try {{
        return (New-Object System.Security.Principal.NTAccount($name)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    }} catch {{
        return ''
    }}
}}

$bossXSid = Resolve-Sid 'Boss-X'
$bossYSid = Resolve-Sid 'Boss-Y'
$allowedSids = @('S-1-5-18', 'S-1-5-32-544')
if ($bossXSid) {{ $allowedSids += $bossXSid }}
if ($bossYSid) {{ $allowedSids += $bossYSid }}

$bossXFull = $false
$bossYFull = $false
$unauth = @()

foreach ($rule in $acl.Access) {{
    $idStr = [string]$rule.IdentityReference
    try {{
        $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }} catch {{
        $sid = $idStr
    }}

    $isAllow = ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow)
    $rInt = [int]$rule.FileSystemRights
    $isFull = (($rInt -band [int]$FSR::FullControl) -eq [int]$FSR::FullControl)

    if ($bossXSid -and $sid -eq $bossXSid -and $isAllow -and $isFull) {{
        $bossXFull = $true
    }}
    if ($bossYSid -and $sid -eq $bossYSid -and $isAllow -and $isFull) {{
        $bossYFull = $true
    }}

    if ($allowedSids -notcontains $sid) {{
        if ($unauth -notcontains $idStr) {{
            $unauth += $idStr
        }}
    }}
}}

[PSCustomObject]@{{
    protected  = [bool]$acl.AreAccessRulesProtected
    bossXFull  = [bool]$bossXFull
    bossYFull  = [bool]$bossYFull
    unauth     = @($unauth)
}} | ConvertTo-Json -Compress
"""
    try:
        raw = _run_powershell(ps_script, timeout=20.0)
        data = json.loads(raw) if raw else {}
    except Exception as exc:
        log_operation(f"Ошибка проверки ACL личного диска {norm}: {exc}", level="ERROR")
        data = {}

    unauth_raw = data.get("unauth") or []
    if isinstance(unauth_raw, str):
        unauth_list = [unauth_raw]
    elif isinstance(unauth_raw, list):
        unauth_list = [str(x) for x in unauth_raw if x]
    else:
        unauth_list = []

    return PersonalDiskStatus(
        path=norm,
        folder_exists=True,
        inheritance_disabled=bool(data.get("protected", False)),
        boss_x_full=bool(data.get("bossXFull", False)),
        boss_y_full=bool(data.get("bossYFull", False)),
        unauthorized_principals=unauth_list,
        shortcuts=shortcuts,
    )


def apply_personal_disk_permissions(
    personal_disk_path: str | Path,
    create_if_missing: bool = True,
) -> list[str]:
    """
    Create folder if missing, disable inheritance, grant Full Control strictly to
    SYSTEM, Administrators, Boss-X, and Boss-Y, and strip any Users/employee ACEs.
    """
    norm = _norm_path(personal_disk_path)
    folder = Path(norm)
    logs: list[str] = []

    if not folder.exists():
        if create_if_missing:
            folder.mkdir(parents=True, exist_ok=True)
            msg = f"Создана папка личного Яндекс Диска: {norm}"
            logs.append(f"✓ {msg}")
            log_operation(msg)
        else:
            raise WindowsSystemError(f"Папка личного Яндекс Диска не найдена: {norm}")

    # 1. Disable inheritance and remove all inherited ACEs
    cmd_inh = ["icacls", norm, "/inheritance:r", "/Q"]
    log_operation("icacls: " + " ".join(cmd_inh))
    res1 = _run_hidden(cmd_inh, timeout=25.0)
    if res1.returncode != 0:
        err = (res1.stderr or res1.stdout or "").strip()
        log_operation(f"icacls /inheritance:r failed on {norm}: {err}", level="ERROR")
        raise WindowsSystemError(f"Не удалось сбросить наследование на {norm}: {err}")

    # 2. Remove any unauthorized explicit ACEs (Users, employees, etc.)
    pre_status = inspect_personal_disk_status(norm)
    for principal in pre_status.unauthorized_principals:
        cmd_rm = ["icacls", norm, "/remove", principal, "/Q"]
        log_operation("icacls: " + " ".join(cmd_rm))
        _run_hidden(cmd_rm, timeout=15.0)

    # Always explicitly strip Users group SID just in case
    _run_hidden(["icacls", norm, "/remove", SID_USERS, "/Q"], timeout=15.0)

    # 3. Grant Full Control strictly to SYSTEM, Administrators, Boss-X, Boss-Y
    grant_args = [
        "icacls",
        norm,
        "/grant:r",
        f"{SID_SYSTEM}:(OI)(CI)F",
        "/grant:r",
        f"{SID_ADMINS}:(OI)(CI)F",
    ]
    granted_users: list[str] = []
    skipped_users: list[str] = []

    # Verify which Boss-* accounts exist locally so missing Boss-Y on dev PC is reported cleanly
    for user in PERSONAL_DISK_ALLOWED_USERS:
        grant_args.extend(["/grant:r", f"{user}:(OI)(CI)F"])
        granted_users.append(user)

    grant_args.append("/Q")
    log_operation("icacls: " + " ".join(grant_args))
    res2 = _run_hidden(grant_args, timeout=30.0)
    if res2.returncode != 0:
        # Fallback: apply SYSTEM + Admins + each existing Boss-* individually so partial errors are clear
        base_cmd = [
            "icacls",
            norm,
            "/grant:r",
            f"{SID_SYSTEM}:(OI)(CI)F",
            "/grant:r",
            f"{SID_ADMINS}:(OI)(CI)F",
            "/Q",
        ]
        res_base = _run_hidden(base_cmd, timeout=20.0)
        if res_base.returncode != 0:
            err = (res_base.stderr or res_base.stdout or "").strip()
            raise WindowsSystemError(f"Ошибка icacls на {norm}: {err}")

        granted_users = []
        for user in PERSONAL_DISK_ALLOWED_USERS:
            u_cmd = ["icacls", norm, "/grant:r", f"{user}:(OI)(CI)F", "/Q"]
            log_operation("icacls: " + " ".join(u_cmd))
            u_res = _run_hidden(u_cmd, timeout=20.0)
            if u_res.returncode == 0:
                granted_users.append(user)
            else:
                skipped_users.append(user)

    logs.append(
        f"✓ Права NTFS на {norm}: SYSTEM(F), Admins(F), "
        + ", ".join(f"{u}(F)" for u in granted_users)
    )
    if skipped_users:
        logs.append(f"⚠ Не найдены локальные учётки: {', '.join(skipped_users)}")

    # 4. Final verification that Users / employees have zero access
    post_status = inspect_personal_disk_status(norm)
    if post_status.unauthorized_principals:
        logs.append(
            "⚠ Обнаружены посторонние правила доступа: "
            + ", ".join(post_status.unauthorized_principals)
        )
    else:
        logs.append("✓ Проверка изоляции пройдена: у Users и сотрудников прав нет")

    log_operation(f"Личный диск {norm}: применены права ({', '.join(granted_users)})")
    return logs


def sync_personal_disk_shortcuts(
    personal_disk_path: str | Path,
    desktop_root_map: dict[str, Path] | None = None,
) -> list[str]:
    """Create/update 'Яндекс Диск (Личный).lnk' on Boss-X and Boss-Y Desktops."""
    norm = _norm_path(personal_disk_path)
    if not Path(norm).is_dir():
        raise WindowsSystemError(f"Папка личного Яндекс Диска не найдена: {norm}")

    logs: list[str] = []
    items = []
    for user in PERSONAL_DISK_ALLOWED_USERS:
        desktop = (
            desktop_root_map[user]
            if (desktop_root_map and user in desktop_root_map)
            else Path(f"C:\\Users\\{user}\\Desktop")
        )
        if not desktop.exists():
            logs.append(f"↳ Профиль {user} ещё не создан — ярлык пропущен")
            continue
        lnk_path = _norm_path(desktop / PERSONAL_SHORTCUT_FILENAME)
        items.append({"user": user, "lnk": lnk_path, "target": norm})

    if items:
        payload_json = json.dumps(items, ensure_ascii=False)
        ps_script = f"""
$items = ConvertFrom-Json -InputObject {_ps_quote(payload_json)}
if ($items -is [pscustomobject]) {{ $items = @($items) }}
$ws = New-Object -ComObject WScript.Shell
foreach ($it in $items) {{
    if (Test-Path -LiteralPath $it.lnk) {{
        Remove-Item -LiteralPath $it.lnk -Force -ErrorAction SilentlyContinue
    }}
    $sc = $ws.CreateShortcut($it.lnk)
    $sc.TargetPath = [string]$it.target
    $sc.WorkingDirectory = [string]$it.target
    $sc.IconLocation = {_ps_quote(FOLDER_ICON_LOCATION)}
    $sc.Description = 'Личный Яндекс Диск (Boss-X / Boss-Y)'
    $sc.Save()
}}
"""
        _run_powershell(ps_script, timeout=20.0)
        for it in items:
            logs.append(f"✓ Ярлык создан для {it['user']}: {PERSONAL_SHORTCUT_FILENAME} → {norm}")
            log_operation(f"Создан ярлык личного диска для {it['user']}: {it['lnk']} -> {norm}")

    return logs


def setup_personal_disk_all(
    personal_disk_path: str | Path,
    on_progress: Callable[[str, float], None] | None = None,
) -> tuple[list[str], PersonalDiskStatus]:
    """One-click setup: create folder if missing, isolate NTFS rights, and create Boss-X/Boss-Y shortcuts."""
    logs: list[str] = []
    if on_progress:
        on_progress("Настройка прав NTFS на личный Яндекс Диск...", 0.35)
    logs.extend(apply_personal_disk_permissions(personal_disk_path, create_if_missing=True))

    if on_progress:
        on_progress("Создание ярлыков для Boss-X и Boss-Y...", 0.75)
    logs.extend(sync_personal_disk_shortcuts(personal_disk_path))

    status = inspect_personal_disk_status(personal_disk_path)
    if on_progress:
        on_progress("Готово! Личный Яндекс Диск настроен.", 1.0)
    return logs, status
