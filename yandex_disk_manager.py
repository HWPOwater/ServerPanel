"""NTFS permissions (icacls / Get-Acl) and Desktop shortcuts manager for Yandex.Disk."""

from __future__ import annotations

import json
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

    @property
    def shortcut_filename(self) -> str:
        if self.level == 2 and self.parent_name:
            return f"{self.parent_name} - {self.name} (Яндекс Диск).lnk"
        return f"{self.name} (Яндекс Диск).lnk"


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


def sync_desktop_shortcut(
    username: str,
    node: FolderNode,
    level: str,
) -> str | None:
    """
    Create or remove Desktop .lnk shortcut for `username` if their Desktop folder exists.
    Returns short status string for logging, or None if skipped.
    """
    desktop_dir = Path(f"C:\\Users\\{username}\\Desktop")
    if not desktop_dir.exists():
        return f"Рабочий стол C:\\Users\\{username}\\Desktop не найден — ярлык пропущен"

    lnk_path = desktop_dir / node.shortcut_filename

    if level in (PERM_READ, PERM_FULL):
        ps_script = f"""
$ws = New-Object -ComObject WScript.Shell
$sc = $ws.CreateShortcut({_ps_quote(str(lnk_path))})
$sc.TargetPath = {_ps_quote(str(node.path))}
$sc.WorkingDirectory = {_ps_quote(str(node.path))}
$sc.Description = {_ps_quote(f"Яндекс Диск — {node.name}")}
$sc.Save()
"""
        _run_powershell(ps_script, timeout=15.0)
        return f"Ярлык создан: {node.shortcut_filename}"

    # PERM_NONE -> remove shortcut if present
    if lnk_path.exists():
        try:
            lnk_path.unlink()
            return f"Ярлык удалён: {node.shortcut_filename}"
        except Exception as exc:
            return f"Не удалось удалить ярлык {node.shortcut_filename}: {exc}"
    return None


def apply_user_permissions_batch(
    root_folder: str | Path,
    username: str,
    changes: list[tuple[FolderNode, str]],
    manage_shortcuts: bool = True,
    on_progress: Callable[[str, float], None] | None = None,
) -> list[str]:
    """
    Apply root protection + list of (FolderNode, target_level) changes for `username`.
    Returns log lines describing every action taken.
    """
    logs: list[str] = []
    total_steps = max(1, len(changes) + 1)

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

        if manage_shortcuts:
            sc_note = sync_desktop_shortcut(username, node, target_level)
            if sc_note:
                logs.append(f"   ↳ {sc_note}")

    if on_progress:
        on_progress("Готово! Все права успешно применены.", 1.0)
    return logs
