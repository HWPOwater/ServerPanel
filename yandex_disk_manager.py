"""NTFS permissions (icacls / Get-Acl) and Desktop shortcuts manager for Yandex.Disk."""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from windows_manager import (
    EmployeeInfo,
    WindowsSystemError,
    _ps_quote,
    _run_hidden,
    _run_powershell,
    get_local_users,
)

# Permission levels
PERM_NONE = "none"
PERM_READ = "read"
PERM_FULL = "full"

# Well-known Windows SIDs (locale-independent)
SID_SYSTEM = "*S-1-5-18"
SID_ADMINS = "*S-1-5-32-544"
SID_USERS = "*S-1-5-32-545"

# Unified shortcut folder name on employee's Desktop
SHORTCUTS_FOLDER_NAME = "Яндекс Диск — Персональный доступ"

# Hidden/system folders inside Yandex.Disk to skip from UI
IGNORED_FOLDER_PREFIXES = (".", "$")


@dataclass
class FolderNode:
    """Represents a 1st- or 2nd-level subfolder inside Yandex.Disk."""

    name: str
    path: Path
    level: int  # 1 or 2
    parent_name: str = ""
    children: list[FolderNode] = field(default_factory=list)

    @property
    def key(self) -> str:
        return str(self.path)

    def shortcut_filename_for(self, level: str) -> str:
        """Build clean .lnk filename based on folder depth and permission level."""
        base = f"{self.parent_name} — {self.name}" if (self.level == 2 and self.parent_name) else self.name
        if level == PERM_READ:
            return f"{base} (только чтение).lnk"
        return f"{base}.lnk"


def get_non_admin_employees() -> list[EmployeeInfo]:
    """Return local Windows employees excluding Administrators (e.g. Boss-X)."""
    users = get_local_users()
    non_admins = [u for u in users if not u.is_admin]
    non_admins.sort(key=lambda u: u.username.lower())
    return non_admins


def scan_yandex_folders(root_folder: str | Path) -> list[FolderNode]:
    """Scan 1st-level and 2nd-level subdirectories inside Yandex.Disk root."""
    root = Path(root_folder)
    if not root.exists():
        raise WindowsSystemError(f"Папка Яндекс Диска не найдена: {root}")
    if not root.is_dir():
        raise WindowsSystemError(f"Указанный путь не является папкой: {root}")

    nodes: list[FolderNode] = []
    try:
        level1_dirs = sorted(
            [
                p
                for p in root.iterdir()
                if p.is_dir() and not p.name.startswith(IGNORED_FOLDER_PREFIXES)
            ],
            key=lambda p: p.name.lower(),
        )
    except PermissionError as exc:
        raise WindowsSystemError(
            f"Нет прав на чтение папки {root}. Запустите программу от имени администратора."
        ) from exc

    for l1 in level1_dirs:
        children: list[FolderNode] = []
        try:
            level2_dirs = sorted(
                [
                    c
                    for c in l1.iterdir()
                    if c.is_dir() and not c.name.startswith(IGNORED_FOLDER_PREFIXES)
                ],
                key=lambda p: p.name.lower(),
            )
            for l2 in level2_dirs:
                children.append(
                    FolderNode(
                        name=l2.name,
                        path=l2,
                        level=2,
                        parent_name=l1.name,
                    )
                )
        except Exception:
            # If a subfolder cannot be enumerated, still show the parent cleanly
            pass

        nodes.append(
            FolderNode(
                name=l1.name,
                path=l1,
                level=1,
                children=children,
            )
        )

    return nodes


def read_user_permissions(
    username: str,
    folder_paths: list[str],
) -> dict[str, str]:
    """
    Read real NTFS permissions of `username` for each folder in `folder_paths`.
    Returns dict: path_str -> 'none' | 'read' | 'full'.
    Uses .NET Get-Acl with user SID resolution (100% locale- and Cyrillic-safe).
    """
    if not folder_paths:
        return {}

    paths_json = json.dumps(folder_paths, ensure_ascii=False)
    ps_script = f"""
$userName = {_ps_quote(username)}
$pathsJson = {_ps_quote(paths_json)}
$paths = ConvertFrom-Json -InputObject $pathsJson
if ($paths -is [string]) {{ $paths = @($paths) }}

try {{
    $ntAccount = New-Object System.Security.Principal.NTAccount($userName)
    $userSid = $ntAccount.Translate([System.Security.Principal.SecurityIdentifier]).Value
}} catch {{
    throw "Не удалось определить SID пользователя '$userName': $($_.Exception.Message)"
}}

$FSR = [System.Security.AccessControl.FileSystemRights]
$fullMask = [int]($FSR::FullControl -bor $FSR::Modify -bor $FSR::WriteData -bor $FSR::CreateFiles)
$readMask = [int]($FSR::ReadAndExecute -bor $FSR::Read -bor $FSR::ListDirectory)

$result = @{{}}
foreach ($p in $paths) {{
    if (-not (Test-Path -LiteralPath $p)) {{
        $result[$p] = 'none'
        continue
    }}
    try {{
        $acl = Get-Acl -LiteralPath $p
        $allowMask = 0
        $denyReadOrWrite = $false

        foreach ($rule in $acl.Access) {{
            try {{
                $ruleSid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
            }} catch {{
                continue
            }}
            if ($ruleSid -ne $userSid) {{ continue }}

            $rInt = [int]$rule.FileSystemRights
            if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Deny) {{
                if (($rInt -band ($fullMask -bor $readMask)) -ne 0) {{
                    $denyReadOrWrite = $true
                }}
            }} else {{
                $allowMask = $allowMask -bor $rInt
            }}
        }}

        if ($denyReadOrWrite) {{
            $result[$p] = 'none'
        }} elseif (($allowMask -band [int]$FSR::FullControl) -eq [int]$FSR::FullControl -or
                  ($allowMask -band [int]$FSR::Modify) -eq [int]$FSR::Modify -or
                  ($allowMask -band [int]$FSR::WriteData) -eq [int]$FSR::WriteData) {{
            $result[$p] = 'full'
        }} elseif (($allowMask -band [int]$FSR::ReadAndExecute) -eq [int]$FSR::ReadAndExecute -or
                  ($allowMask -band [int]$FSR::Read) -eq [int]$FSR::Read) {{
            $result[$p] = 'read'
        }} else {{
            $result[$p] = 'none'
        }}
    }} catch {{
        $result[$p] = 'none'
    }}
}}

$result | ConvertTo-Json -Compress
"""
    raw = _run_powershell(ps_script, timeout=30.0)
    if not raw:
        return {p: PERM_NONE for p in folder_paths}

    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {p: str(parsed.get(p, PERM_NONE)) for p in folder_paths}
    except json.JSONDecodeError:
        pass
    return {p: PERM_NONE for p in folder_paths}


def ensure_root_permissions(root_folder: str | Path) -> None:
    """
    Enforce strict NTFS permissions on C:\\Yandex.Disk root:
      - SYSTEM (*S-1-5-18): (OI)(CI)F
      - Administrators (*S-1-5-32-544): (OI)(CI)F
      - Users (*S-1-5-32-545): (X)  (Traverse only, no inheritance)
    """
    root_str = str(Path(root_folder))
    proc = _run_hidden(
        [
            "icacls",
            root_str,
            "/inheritance:r",
            "/grant:r",
            f"{SID_SYSTEM}:(OI)(CI)F",
            "/grant:r",
            f"{SID_ADMINS}:(OI)(CI)F",
            "/grant:r",
            f"{SID_USERS}:(X)",
            "/Q",
        ],
        timeout=25.0,
    )
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        raise WindowsSystemError(
            f"Не удалось настроить права корневой папки {root_str}. {msg}".strip()
        )


def _is_inheritance_disabled(folder_path: str) -> bool:
    """Check if NTFS inheritance is already disabled (AreAccessRulesProtected) on folder."""
    script = f"(Get-Acl -LiteralPath {_ps_quote(folder_path)}).AreAccessRulesProtected"
    try:
        out = _run_powershell(script, timeout=10.0)
        return out.strip().lower() == "true"
    except Exception:
        return False


def apply_folder_permission(
    folder_path: str | Path,
    username: str,
    level: str,
    folder_depth: int = 1,
) -> None:
    """
    Apply NTFS permission (`none`, `read`, `full`) for `username` on `folder_path` via icacls.
    - Ensures inheritance from parent/root is disabled without wiping other employees' rights.
    - Guarantees SYSTEM (*S-1-5-18:(OI)(CI)F) and Administrators (*S-1-5-32-544:(OI)(CI)F).
    - Applies /remove:g, /grant:r (OI)(CI)RX, or /grant:r (OI)(CI)M.
    """
    path_str = str(Path(folder_path))

    # Step 1: Ensure inheritance is disabled cleanly and SYSTEM + Admins always retain Full Control.
    # For level 1: /inheritance:r drops root's Users:(X) and inherited ACEs while preserving all explicit employee ACEs.
    # For level 2: if inheritance is still enabled, /inheritance:d converts parent's employee ACEs into explicit ACEs
    # so other employees don't lose access to this subfolder when we customize access for `username`.
    if folder_depth >= 2 and not _is_inheritance_disabled(path_str):
        prep_args = [
            "icacls",
            path_str,
            "/inheritance:d",
            "/grant:r",
            f"{SID_SYSTEM}:(OI)(CI)F",
            "/grant:r",
            f"{SID_ADMINS}:(OI)(CI)F",
            "/Q",
        ]
    else:
        prep_args = [
            "icacls",
            path_str,
            "/inheritance:r",
            "/grant:r",
            f"{SID_SYSTEM}:(OI)(CI)F",
            "/grant:r",
            f"{SID_ADMINS}:(OI)(CI)F",
            "/Q",
        ]

    prep = _run_hidden(prep_args, timeout=25.0)
    if prep.returncode != 0:
        msg = (prep.stderr or prep.stdout or "").strip()
        raise WindowsSystemError(
            f"Не удалось подготовить наследование для «{path_str}». {msg}".strip()
        )

    # Step 2: Apply user's specific permission
    if level == PERM_NONE:
        cmd = ["icacls", path_str, "/remove:g", username, "/Q"]
    elif level == PERM_READ:
        cmd = ["icacls", path_str, "/grant:r", f"{username}:(OI)(CI)RX", "/Q"]
    elif level == PERM_FULL:
        cmd = ["icacls", path_str, "/grant:r", f"{username}:(OI)(CI)M", "/Q"]
    else:
        raise WindowsSystemError(f"Неизвестный уровень доступа: {level}")

    res = _run_hidden(cmd, timeout=25.0)
    if res.returncode != 0:
        msg = (res.stderr or res.stdout or "").strip()
        raise WindowsSystemError(
            f"Ошибка icacls для «{path_str}» ({username}): {msg}".strip()
        )


def _normalize_folder_path(path: Path | str) -> str:
    """Return clean absolute Windows path (e.g. C:\\Yandex.Disk\\Pro100) without trailing slash."""
    return os.path.normpath(os.path.abspath(str(path)))


def _collect_desired_shortcuts(
    folders: list[FolderNode],
    perms: dict[str, str],
) -> dict[str, tuple[str, str]]:
    """
    Build mapping: lnk_filename -> (normalized_target_path, description)
    for all existing folders where user has read or full access.
    Level-2 subfolders get their own shortcut when their permission differs from their Level-1 parent
    (e.g., parent is 'none' or 'read' while subfolder is 'full', or vice versa).
    """
    desired: dict[str, tuple[str, str]] = {}
    for l1 in folders:
        l1_perm = perms.get(l1.key, PERM_NONE)
        l1_target = _normalize_folder_path(l1.path)
        if l1_perm in (PERM_READ, PERM_FULL) and Path(l1_target).is_dir():
            fname = l1.shortcut_filename_for(l1_perm)
            desired[fname] = (l1_target, f"Яндекс Диск — {l1.name}")

        for l2 in l1.children:
            l2_perm = perms.get(l2.key, PERM_NONE)
            l2_target = _normalize_folder_path(l2.path)
            if l2_perm in (PERM_READ, PERM_FULL) and l2_perm != l1_perm and Path(l2_target).is_dir():
                fname = l2.shortcut_filename_for(l2_perm)
                desired[fname] = (l2_target, f"Яндекс Диск — {l1.name} / {l2.name}")

    return desired


def _cleanup_legacy_desktop_shortcuts(desktop_dir: Path) -> int:
    """Remove legacy v1.1 single shortcuts '* (Яндекс Диск).lnk' from Desktop root."""
    removed = 0
    try:
        for item in desktop_dir.glob("* (Яндекс Диск).lnk"):
            if item.is_file():
                try:
                    item.unlink()
                    removed += 1
                except Exception:
                    pass
    except Exception:
        pass
    return removed


FOLDER_ICON_LOCATION = r"%SystemRoot%\System32\shell32.dll,3"


def _create_shortcuts_batch(
    shortcuts_dir: Path,
    items: dict[str, tuple[str, str]],
) -> list[tuple[str, str, bool]]:
    """
    Freshly create .lnk files inside shortcuts_dir via WScript.Shell (PowerShell UTF-16LE Base64)
    with explicit TargetPath, WorkingDirectory, and standard Windows folder IconLocation.
    Reads back every created .lnk to verify TargetPath and returns list of (filename, target, ok).
    """
    if not items:
        return []

    payload = []
    for fname, (target_path, desc) in items.items():
        norm_target = _normalize_folder_path(target_path)
        if not Path(norm_target).is_dir():
            continue
        lnk_path = _normalize_folder_path(shortcuts_dir / fname)
        payload.append(
            {
                "name": fname,
                "lnk": lnk_path,
                "target": norm_target,
                "desc": desc,
            }
        )

    if not payload:
        return []

    payload_json = json.dumps(payload, ensure_ascii=False)
    ps_script = f"""
$items = ConvertFrom-Json -InputObject {_ps_quote(payload_json)}
if ($items -is [pscustomobject]) {{ $items = @($items) }}
$ws = New-Object -ComObject WScript.Shell
$verified = @()
foreach ($it in $items) {{
    if (Test-Path -LiteralPath $it.lnk) {{
        Remove-Item -LiteralPath $it.lnk -Force -ErrorAction SilentlyContinue
    }}
    $sc = $ws.CreateShortcut($it.lnk)
    $sc.TargetPath = [string]$it.target
    $sc.WorkingDirectory = [string]$it.target
    $sc.IconLocation = {_ps_quote(FOLDER_ICON_LOCATION)}
    $sc.Description = [string]$it.desc
    $sc.Save()

    # Read back saved .lnk to confirm TargetPath is valid
    $check = $ws.CreateShortcut($it.lnk)
    $ok = ([string]$check.TargetPath -eq [string]$it.target) -and (Test-Path -LiteralPath $check.TargetPath)
    $verified += [PSCustomObject]@{{
        name   = [string]$it.name
        target = [string]$check.TargetPath
        ok     = [bool]$ok
    }}
}}
$verified | ConvertTo-Json -Compress
"""
    raw = _run_powershell(ps_script, timeout=30.0)
    results: list[tuple[str, str, bool]] = []
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed = [parsed]
            if isinstance(parsed, list):
                for entry in parsed:
                    results.append(
                        (
                            str(entry.get("name") or ""),
                            str(entry.get("target") or ""),
                            bool(entry.get("ok", False)),
                        )
                    )
        except json.JSONDecodeError:
            pass
    return results


def sync_user_shortcuts_folder(
    username: str,
    folders: list[FolderNode],
    perms: dict[str, str] | None = None,
    desktop_root_override: Path | None = None,
) -> list[str]:
    """
    Fully synchronize C:\\Users\\<username>\\Desktop\\Яндекс Диск — Персональный доступ
    with the user's real NTFS permissions:
      - Skips gracefully if Desktop does not exist (profile not created yet).
      - Removes legacy '* (Яндекс Диск).lnk' files from Desktop root.
      - Removes outdated/revoked .lnk files or the whole folder if no access remains.
      - Creates/updates all valid .lnk shortcuts and ensures user can read/launch them.
    """
    desktop_dir = desktop_root_override or Path(f"C:\\Users\\{username}\\Desktop")
    if not desktop_dir.exists():
        return [f"Профиль {username} ещё не создан (пользователь не входил в систему)"]

    if perms is None:
        all_paths = [n.key for n in folders] + [c.key for n in folders for c in n.children]
        perms = read_user_permissions(username, all_paths)

    logs: list[str] = []
    legacy_removed = _cleanup_legacy_desktop_shortcuts(desktop_dir)
    if legacy_removed > 0:
        logs.append(f"Удалено старых ярлыков с рабочего стола: {legacy_removed}")

    desired = _collect_desired_shortcuts(folders, perms)
    shortcuts_dir = desktop_dir / SHORTCUTS_FOLDER_NAME

    if not desired:
        if shortcuts_dir.exists():
            try:
                shutil.rmtree(shortcuts_dir)
                logs.append(f"Доступных папок нет — папка «{SHORTCUTS_FOLDER_NAME}» удалена")
            except Exception as exc:
                logs.append(f"Не удалось удалить пустую папку ярлыков: {exc}")
        else:
            logs.append("Доступных папок нет — ярлыки не требуются")
        return logs

    shortcuts_dir.mkdir(parents=True, exist_ok=True)

    # Remove stale / revoked / renamed shortcuts inside the folder
    removed_stale = 0
    for existing in list(shortcuts_dir.glob("*.lnk")):
        if existing.name not in desired:
            try:
                existing.unlink()
                removed_stale += 1
            except Exception:
                pass

    # Freshly create/refresh all desired shortcuts and verify TargetPath readback
    verified = _create_shortcuts_batch(shortcuts_dir, desired)

    # Ensure folder & shortcuts inherit Desktop ACL and are readable/executable by the employee
    acl_warn = ""
    if desktop_root_override is None:
        try:
            acl_res = _run_hidden(
                [
                    "icacls",
                    str(shortcuts_dir),
                    "/inheritance:e",
                    "/grant",
                    f"{username}:(OI)(CI)RX",
                    "/T",
                    "/Q",
                ],
                timeout=15.0,
            )
            if acl_res.returncode != 0:
                acl_warn = f" (предупреждение прав: {(acl_res.stderr or acl_res.stdout or '').strip()})"
        except Exception as exc:
            acl_warn = f" (предупреждение прав: {exc})"

    ok_items = [(n, t) for n, t, ok in verified if ok]
    bad_items = [(n, t) for n, t, ok in verified if not ok]

    summary = f"Папка ярлыков синхронизирована (ярлыков: {len(ok_items)}"
    if removed_stale > 0:
        summary += f", удалено устаревших: {removed_stale}"
    if bad_items:
        summary += f", ошибок проверки: {len(bad_items)}"
    summary += ")" + acl_warn
    logs.append(summary)

    # Diagnostic examples: <ShortcutName> -> <TargetPath>
    for fname, target in ok_items[:3]:
        logs.append(f"   {fname} → {target}")
    for fname, target in bad_items[:2]:
        logs.append(f"   ⚠ Ошибка проверки: {fname} → {target or '(пусто)'}")
    return logs


def sync_all_employees_shortcuts(
    root_folder: str | Path,
    on_progress: Callable[[str, float], None] | None = None,
) -> list[str]:
    """Synchronize shortcut folders for all non-admin employees in one pass."""
    if on_progress:
        on_progress("Сканирование папок Яндекс Диска и списка сотрудников...", 0.05)

    folders = scan_yandex_folders(root_folder)
    employees = get_non_admin_employees()
    if not employees:
        return ["Нет локальных сотрудников (без прав администратора) для обновления ярлыков."]

    logs: list[str] = []
    total = len(employees)
    for idx, emp in enumerate(employees, start=1):
        if on_progress:
            on_progress(f"Обновление ярлыков ({idx}/{total}): {emp.username}...", idx / total)
        emp_logs = sync_user_shortcuts_folder(emp.username, folders)
        logs.append(f"• {emp.username}: " + "; ".join(emp_logs))

    if on_progress:
        on_progress("Готово! Ярлыки обновлены для всех сотрудников.", 1.0)
    return logs


def apply_user_permissions_batch(
    root_folder: str | Path,
    username: str,
    changes: list[tuple[FolderNode, str]],
    folders: list[FolderNode] | None = None,
    manage_shortcuts: bool = True,
    on_progress: Callable[[str, float], None] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """
    Apply root protection + list of (FolderNode, target_level) changes for `username`,
    then re-read real NTFS permissions and (if enabled) fully sync the user's shortcut folder.
    Returns (log_lines, fresh_perms).
    """
    logs: list[str] = []
    extra_steps = 2 if manage_shortcuts else 1
    total_steps = max(1, len(changes) + extra_steps)

    if on_progress:
        on_progress("Проверка и защита корневой папки Яндекс Диска...", 0.05)
    ensure_root_permissions(root_folder)
    logs.append(f"✓ Корневая папка {root_folder}: SYSTEM(F), Admins(F), Users(Traverse X)")

    level_labels = {
        PERM_NONE: "Нет доступа",
        PERM_READ: "Только чтение (RX)",
        PERM_FULL: "Полный доступ (M)",
    }

    for idx, (node, target_level) in enumerate(changes, start=1):
        frac = idx / total_steps
        if on_progress:
            on_progress(f"Применение ({idx}/{len(changes)}): {node.name}...", frac)

        apply_folder_permission(
            folder_path=node.path,
            username=username,
            level=target_level,
            folder_depth=node.level,
        )
        logs.append(f"✓ {node.name} → {level_labels.get(target_level, target_level)}")

    all_folders = folders if folders is not None else scan_yandex_folders(root_folder)
    all_paths = [n.key for n in all_folders] + [c.key for n in all_folders for c in n.children]
    fresh_perms = read_user_permissions(username, all_paths)

    if manage_shortcuts:
        if on_progress:
            on_progress(f"Синхронизация папки ярлыков для {username}...", (len(changes) + 1) / total_steps)
        sc_logs = sync_user_shortcuts_folder(username, all_folders, perms=fresh_perms)
        for line in sc_logs:
            logs.append(f"↳ {line}")

    if on_progress:
        on_progress("Готово! Все права успешно применены.", 1.0)
    return logs, fresh_perms
