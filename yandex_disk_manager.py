"""NTFS permissions (icacls / Get-Acl) and Desktop shortcuts manager for Yandex.Disk."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from config_manager import log_operation
from personal_disk_manager import (
    assert_personal_disk_guardrail,
    is_personal_disk_path,
)
from windows_manager import (
    EmployeeInfo,
    WindowsSystemError,
    _ps_quote,
    _run_hidden,
    _run_powershell,
    get_current_username,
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

    def junction_name_for(self, level: str) -> str:
        """Build clean NTFS junction folder name based on depth and permission level."""
        base = f"{self.parent_name} — {self.name}" if (self.level == 2 and self.parent_name) else self.name
        if level == PERM_READ:
            return f"{base} (только чтение)"
        return base


def get_non_admin_employees() -> list[EmployeeInfo]:
    """Return local Windows employees excluding Administrators (e.g. Boss-X)."""
    users = get_local_users()
    non_admins = [u for u in users if not u.is_admin]
    non_admins.sort(key=lambda u: u.username.lower())
    return non_admins


def scan_yandex_folders(
    root_folder: str | Path,
    exclude_personal_path: str | Path | None = None,
) -> list[FolderNode]:
    """
    Scan 1st-level and 2nd-level subdirectories inside Yandex.Disk root.
    Strictly hides `exclude_personal_path` (smark personal disk) if it lives inside root_folder.
    """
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
                if p.is_dir()
                and not p.name.startswith(IGNORED_FOLDER_PREFIXES)
                and not is_personal_disk_path(p, exclude_personal_path)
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
                    if c.is_dir()
                    and not c.name.startswith(IGNORED_FOLDER_PREFIXES)
                    and not is_personal_disk_path(c, exclude_personal_path)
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


def resolve_yandex_owner(configured_owner: str | None = None) -> str:
    """Return configured Yandex.Disk owner account (e.g. Boss-X) or current Windows user."""
    cleaned = (configured_owner or "").strip()
    return cleaned or get_current_username()


def ensure_root_permissions(
    root_folder: str | Path,
    owner: str | None = None,
) -> None:
    """
    Enforce strict NTFS permissions on C:\\Yandex.Disk root:
      - SYSTEM (*S-1-5-18): (OI)(CI)F
      - Administrators (*S-1-5-32-544): (OI)(CI)F
      - Owner (<owner>): (OI)(CI)F  (explicit Full Control so UAC split-token apps like Yandex.Disk/PRO100 work)
      - Users (*S-1-5-32-545): (X,RA,REA)  (Traverse + ReadAttributes + ReadExtendedAttributes, no inheritance)
    """
    root_str = str(Path(root_folder))
    owner_name = resolve_yandex_owner(owner)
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
            f"{owner_name}:(OI)(CI)F",
            "/grant:r",
            f"{SID_USERS}:(X,RA,REA)",
            "/Q",
        ],
        timeout=25.0,
    )
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        raise WindowsSystemError(
            f"Не удалось настроить права корневой папки {root_str}. {msg}".strip()
        )


def repair_owner_permissions(
    root_folder: str | Path,
    owner: str | None = None,
    on_progress: Callable[[str, float], None] | None = None,
) -> list[str]:
    """
    Restore explicit Full Control for the Yandex.Disk owner across the entire root tree
    without disturbing any employees' permissions:
      1. Ensures root permissions (SYSTEM, Admins, Owner, Users Traverse/RA/REA).
      2. Runs `icacls "<root>" /grant "<owner>:(OI)(CI)F" /T /C /Q`.
    """
    root_str = _normalize_folder_path(root_folder)
    if not Path(root_str).is_dir():
        raise WindowsSystemError(f"Папка Яндекс Диска не найдена: {root_str}")

    owner_name = resolve_yandex_owner(owner)
    logs: list[str] = []

    if on_progress:
        on_progress(f"Проверка прав корня {root_str}...", 0.25)
    ensure_root_permissions(root_str, owner=owner_name)
    logs.append(f"✓ Корень {root_str}: SYSTEM(F), Admins(F), {owner_name}(F), Users(X,RA,REA)")

    if on_progress:
        on_progress(f"Восстановление полного доступа «{owner_name}» ко всем подпапкам...", 0.65)
    proc = _run_hidden(
        [
            "icacls",
            root_str,
            "/grant",
            f"{owner_name}:(OI)(CI)F",
            "/T",
            "/C",
            "/Q",
        ],
        timeout=120.0,
    )
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        raise WindowsSystemError(
            f"Не удалось восстановить права владельца «{owner_name}» на {root_str}. {msg}".strip()
        )

    logs.append(f"✓ Полный доступ «{owner_name}» восстановлен для всех подпапок и файлов")
    if on_progress:
        on_progress("Готово! Права владельца успешно восстановлены.", 1.0)
    return logs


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
    owner: str | None = None,
    personal_disk_path: str | Path | None = None,
) -> None:
    """
    Apply NTFS permission (`none`, `read`, `full`) for `username` on `folder_path` via icacls.
    - Enforces hardcoded guardrail against unauthorized changes on `personal_disk_path`.
    - Ensures inheritance from parent/root is disabled without wiping other employees' rights.
    - Guarantees SYSTEM (*S-1-5-18:(OI)(CI)F), Administrators (*S-1-5-32-544:(OI)(CI)F),
      and explicit owner (<owner>:(OI)(CI)F) for UAC compatibility.
    - Applies /remove:g, /grant:r (OI)(CI)RX, or /grant:r (OI)(CI)M.
    """
    # Hardcoded Security Guardrail: block any non-Boss-X/Boss-Y access change on personal disk
    assert_personal_disk_guardrail(folder_path, username, personal_disk_path)

    path_str = str(Path(folder_path))
    owner_name = resolve_yandex_owner(owner)

    # Step 1: Ensure inheritance is disabled cleanly and SYSTEM + Admins + Owner retain Full Control.
    if folder_depth >= 2 and not _is_inheritance_disabled(path_str):
        prep_args = [
            "icacls",
            path_str,
            "/inheritance:d",
            "/grant:r",
            f"{SID_SYSTEM}:(OI)(CI)F",
            "/grant:r",
            f"{SID_ADMINS}:(OI)(CI)F",
            "/grant:r",
            f"{owner_name}:(OI)(CI)F",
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
            "/grant:r",
            f"{owner_name}:(OI)(CI)F",
            "/Q",
        ]

    log_operation("icacls: " + " ".join(prep_args))
    prep = _run_hidden(prep_args, timeout=25.0)
    if prep.returncode != 0:
        msg = (prep.stderr or prep.stdout or "").strip()
        log_operation(f"icacls prep failed: {msg}", level="ERROR")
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

    log_operation("icacls: " + " ".join(cmd))
    res = _run_hidden(cmd, timeout=25.0)
    if res.returncode != 0:
        msg = (res.stderr or res.stdout or "").strip()
        log_operation(f"icacls user perm failed: {msg}", level="ERROR")
        raise WindowsSystemError(
            f"Ошибка icacls для «{path_str}» ({username}): {msg}".strip()
        )


def _normalize_folder_path(path: Path | str) -> str:
    """Return clean absolute Windows path (e.g. C:\\Yandex.Disk\\Pro100) without trailing slash."""
    return os.path.normpath(os.path.abspath(str(path)))


def _collect_desired_junctions(
    folders: list[FolderNode],
    perms: dict[str, str],
) -> dict[str, str]:
    """
    Build mapping: junction_name -> normalized_target_path
    for all existing folders where user has read or full access.
    Level-2 subfolders get their own junction when their permission differs from their Level-1 parent.
    """
    desired: dict[str, str] = {}
    for l1 in folders:
        l1_perm = perms.get(l1.key, PERM_NONE)
        l1_target = _normalize_folder_path(l1.path)
        if l1_perm in (PERM_READ, PERM_FULL) and Path(l1_target).is_dir():
            jname = l1.junction_name_for(l1_perm)
            desired[jname] = l1_target

        for l2 in l1.children:
            l2_perm = perms.get(l2.key, PERM_NONE)
            l2_target = _normalize_folder_path(l2.path)
            if l2_perm in (PERM_READ, PERM_FULL) and l2_perm != l1_perm and Path(l2_target).is_dir():
                jname = l2.junction_name_for(l2_perm)
                desired[jname] = l2_target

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


def _safe_remove_junction(link_path: Path) -> bool:
    """
    Remove ONLY the NTFS junction reparse point (NEVER recursive, NEVER touches target files!).
    Uses os.rmdir() with `cmd /c rmdir` fallback.
    """
    path_str = _normalize_folder_path(link_path)
    try:
        os.rmdir(path_str)
        return True
    except OSError:
        pass

    try:
        res = _run_hidden(["cmd.exe", "/c", "rmdir", path_str], timeout=10.0)
        return res.returncode == 0 and not link_path.exists()
    except Exception:
        return False


def _read_junction_target(link_path: Path) -> str | None:
    """Return normalized target path of an NTFS junction, or None if not a junction."""
    try:
        if not os.path.isjunction(str(link_path)):
            return None
        raw = os.readlink(str(link_path))
        # Strip Win32 extended/NT prefix (\\?\ or \??\) if present
        for prefix in ("\\\\?\\", "\\??\\"):
            if raw.startswith(prefix):
                raw = raw[len(prefix):]
        return _normalize_folder_path(raw)
    except Exception:
        return None


def _create_junction(link_path: Path, target_path: str) -> None:
    """Create an NTFS directory junction via `cmd /c mklink /J`."""
    norm_link = _normalize_folder_path(link_path)
    norm_target = _normalize_folder_path(target_path)
    if not Path(norm_target).is_dir():
        raise WindowsSystemError(f"Целевая папка не найдена: {norm_target}")

    res = _run_hidden(
        ["cmd.exe", "/c", "mklink", "/J", norm_link, norm_target],
        timeout=15.0,
    )
    if res.returncode != 0:
        msg = (res.stderr or res.stdout or "").strip()
        raise WindowsSystemError(
            f"Не удалось создать ссылку «{link_path.name}» → {norm_target}: {msg}".strip()
        )


def _clear_and_remove_shortcuts_dir(shortcuts_dir: Path) -> bool:
    """
    Safely remove all junctions (via os.rmdir, NEVER recursive) and .lnk files inside shortcuts_dir,
    then remove shortcuts_dir itself via os.rmdir().
    """
    if not shortcuts_dir.exists():
        return False

    for child in list(shortcuts_dir.iterdir()):
        if child.is_file() or child.is_symlink():
            try:
                child.unlink()
            except Exception:
                pass
        elif os.path.isjunction(str(child)):
            _safe_remove_junction(child)
        elif child.is_dir():
            # Only remove if empty; never recurse to avoid touching any real data
            try:
                os.rmdir(str(child))
            except OSError:
                pass

    return _safe_remove_junction(shortcuts_dir)


def sync_user_shortcuts_folder(
    username: str,
    folders: list[FolderNode],
    perms: dict[str, str] | None = None,
    desktop_root_override: Path | None = None,
) -> list[str]:
    """
    Fully synchronize C:\\Users\\<username>\\Desktop\\Яндекс Диск — Персональный доступ
    with the user's real NTFS permissions using NTFS Junctions (mklink /J):
      - Skips gracefully if Desktop does not exist (profile not created yet).
      - Removes legacy '* (Яндекс Диск).lnk' files from Desktop root and old .lnk inside folder.
      - Removes outdated/revoked junctions strictly via os.rmdir (NEVER touches target files!).
      - Creates/verifies junctions for accessible folders.
      - Protects the container folder with non-inheriting RX for the employee so they cannot
        rename/delete junctions, while target folders keep their real NTFS permissions.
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

    desired = _collect_desired_junctions(folders, perms)
    shortcuts_dir = desktop_dir / SHORTCUTS_FOLDER_NAME

    if not desired:
        if shortcuts_dir.exists():
            if _clear_and_remove_shortcuts_dir(shortcuts_dir):
                logs.append(f"Доступных папок нет — папка «{SHORTCUTS_FOLDER_NAME}» удалена")
            else:
                logs.append(f"Доступных папок нет — не удалось удалить папку «{SHORTCUTS_FOLDER_NAME}»")
        else:
            logs.append("Доступных папок нет — ссылки не требуются")
        return logs

    shortcuts_dir.mkdir(parents=True, exist_ok=True)

    # 1. Remove old .lnk files and stale/revoked junctions inside shortcuts_dir (NEVER recursive!)
    removed_stale = 0
    for child in list(shortcuts_dir.iterdir()):
        if child.is_file() and child.suffix.lower() == ".lnk":
            try:
                child.unlink()
                removed_stale += 1
            except Exception:
                pass
        elif os.path.isjunction(str(child)):
            existing_target = _read_junction_target(child)
            expected_target = desired.get(child.name)
            if expected_target is None or (
                existing_target is not None
                and existing_target.lower() != expected_target.lower()
            ):
                if _safe_remove_junction(child):
                    removed_stale += 1

    # 2. Create missing junctions and verify targets
    ok_items: list[tuple[str, str]] = []
    errors: list[str] = []

    for jname, target_path in desired.items():
        link_path = shortcuts_dir / jname
        existing_target = _read_junction_target(link_path)
        if existing_target and existing_target.lower() == target_path.lower():
            ok_items.append((jname, existing_target))
            continue

        if link_path.exists() or os.path.isjunction(str(link_path)):
            _safe_remove_junction(link_path)

        try:
            _create_junction(link_path, target_path)
            verified_target = _read_junction_target(link_path)
            if verified_target and Path(verified_target).is_dir():
                ok_items.append((jname, verified_target))
            else:
                errors.append(f"{jname} → проверка ссылки не пройдена")
        except Exception as exc:
            errors.append(f"{jname}: {exc}")

    # 3. Protect container folder: SYSTEM(F), Admins(F), Employee(RX — THIS FOLDER ONLY, no inheritance, no /T!)
    acl_warn = ""
    if desktop_root_override is None:
        try:
            acl_res = _run_hidden(
                [
                    "icacls",
                    str(shortcuts_dir),
                    "/inheritance:r",
                    "/grant:r",
                    f"{SID_SYSTEM}:(OI)(CI)F",
                    "/grant:r",
                    f"{SID_ADMINS}:(OI)(CI)F",
                    "/grant:r",
                    f"{username}:RX",
                    "/Q",
                ],
                timeout=15.0,
            )
            if acl_res.returncode != 0:
                acl_warn = f" (предупреждение прав: {(acl_res.stderr or acl_res.stdout or '').strip()})"
        except Exception as exc:
            acl_warn = f" (предупреждение прав: {exc})"

    summary = f"Папка доступа синхронизирована (папок: {len(ok_items)}"
    if removed_stale > 0:
        summary += f", убрано устаревших: {removed_stale}"
    if errors:
        summary += f", ошибок: {len(errors)}"
    summary += ")" + acl_warn
    logs.append(summary)

    for jname, target in ok_items[:3]:
        logs.append(f"   {jname} → {target}")
    for err_line in errors[:2]:
        logs.append(f"   ⚠ {err_line}")
    return logs


def sync_all_employees_shortcuts(
    root_folder: str | Path,
    exclude_personal_path: str | Path | None = None,
    on_progress: Callable[[str, float], None] | None = None,
) -> list[str]:
    """Synchronize shortcut folders for all non-admin employees in one pass."""
    if on_progress:
        on_progress("Сканирование папок Яндекс Диска и списка сотрудников...", 0.05)

    folders = scan_yandex_folders(root_folder, exclude_personal_path=exclude_personal_path)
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
    owner: str | None = None,
    personal_disk_path: str | Path | None = None,
    on_progress: Callable[[str, float], None] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """
    Apply root protection + list of (FolderNode, target_level) changes for `username`,
    then re-read real NTFS permissions and (if enabled) fully sync the user's shortcut folder.
    Always preserves explicit Full Control for `owner` (e.g. Boss-X) under UAC.
    Returns (log_lines, fresh_perms).
    """
    owner_name = resolve_yandex_owner(owner)
    logs: list[str] = []
    extra_steps = 2 if manage_shortcuts else 1
    total_steps = max(1, len(changes) + extra_steps)

    if on_progress:
        on_progress("Проверка и защита корневой папки Яндекс Диска...", 0.05)
    ensure_root_permissions(root_folder, owner=owner_name)
    logs.append(
        f"✓ Корневая папка {root_folder}: SYSTEM(F), Admins(F), {owner_name}(F), Users(X,RA,REA)"
    )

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
            owner=owner_name,
            personal_disk_path=personal_disk_path,
        )
        logs.append(f"✓ {node.name} → {level_labels.get(target_level, target_level)}")

    all_folders = (
        folders
        if folders is not None
        else scan_yandex_folders(root_folder, exclude_personal_path=personal_disk_path)
    )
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
