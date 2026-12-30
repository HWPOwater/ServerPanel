"""Universal folder/drive whitelist, Default-Deny base isolation, cloning, and WG/RDP export."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
import json
import os
import re
import shutil
import threading
from pathlib import Path
from typing import Callable

import psutil

from config_manager import ConfigManager, get_data_dir, log_operation
from file_generator import generate_rdp_file
from personal_disk_manager import (
    PERSONAL_DISK_ALLOWED_USERS,
    apply_personal_disk_permissions,
    assert_personal_disk_guardrail,
)
from windows_manager import (
    WindowsSystemError,
    _ps_quote,
    _run_hidden,
    _run_powershell,
)

SID_SYSTEM = "*S-1-5-18"
SID_ADMINS = "*S-1-5-32-544"
SID_USERS = "*S-1-5-32-545"
SID_AUTH_USERS = "*S-1-5-11"

LEVEL_READ = "read"  # (OI)(CI)RX
LEVEL_FULL = "full"  # (OI)(CI)M

FOLDER_ICON_LOCATION = r"%SystemRoot%\System32\shell32.dll,3"

# System & program directories that MUST NEVER be locked down
PROTECTED_SYSTEM_PATHS = {
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
    r"c:\pro100v7.03x64",
    r"c:\amd",
    r"c:\temp",
}

# Standard data root folders on C:\ closed by Default-Deny base isolation
DEFAULT_DATA_FOLDERS_C = [
    r"C:\Yandex.Disk",
    r"C:\Yandex.Disk-Personal",
    r"C:\Shared",
    r"C:\Projects",
    r"C:\AI-Env",
    r"C:\Data",
]

_RULES_LOCK = threading.RLock()


@dataclass
class AccessRule:
    path: str
    level: str = LEVEL_READ  # 'read' | 'full'
    shortcut: bool = True

    def normalized_path(self) -> str:
        raw = self.path.strip()
        # Preserve drive root trailing backslash (e.g. 'D:\')
        if re.match(r"^[A-Za-z]:\\?$", raw):
            return raw[0].upper() + ":\\"
        return os.path.normpath(os.path.abspath(raw))

    def shortcut_filename(self) -> str:
        norm = self.normalized_path()
        if re.match(r"^[A-Za-z]:\\$", norm):
            drive = norm[0].upper()
            base = f"Диск {drive}"
        else:
            p = Path(norm)
            drive = p.drive.rstrip(":").upper()
            base = f"{p.name} ({drive})" if drive and drive != "C" else p.name
        # Sanitize any characters invalid in Windows filenames
        base = re.sub(r'[<>:"/\\|?*]+', "_", base).strip()
        suffix = " (только чтение)" if self.level == LEVEL_READ else ""
        return f"{base}{suffix}.lnk"


def _is_protected_system_path(path: str | Path) -> bool:
    norm = os.path.normpath(os.path.abspath(str(path))).rstrip("\\").lower()
    if norm in ("c:", r"c:\users"):
        return True
    for sys_path in PROTECTED_SYSTEM_PATHS:
        if norm == sys_path or norm.startswith(sys_path + "\\"):
            return True
    return False


def get_access_rules_path() -> Path:
    return get_data_dir() / "access_rules.json"


def load_all_access_rules(rules_path: Path | None = None) -> dict[str, list[AccessRule]]:
    path = rules_path or get_access_rules_path()
    with _RULES_LOCK:
        if not path.is_file():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
        if not isinstance(raw, dict):
            return {}
        result: dict[str, list[AccessRule]] = {}
        for user, entries in raw.items():
            if not isinstance(entries, list):
                continue
            parsed: list[AccessRule] = []
            for item in entries:
                if isinstance(item, dict) and item.get("path"):
                    lvl = str(item.get("level") or LEVEL_READ)
                    if lvl not in (LEVEL_READ, LEVEL_FULL):
                        lvl = LEVEL_READ
                    parsed.append(
                        AccessRule(
                            path=str(item["path"]),
                            level=lvl,
                            shortcut=bool(item.get("shortcut", True)),
                        )
                    )
            result[str(user)] = parsed
        return result


def save_all_access_rules(
    rules_map: dict[str, list[AccessRule]],
    rules_path: Path | None = None,
) -> None:
    path = rules_path or get_access_rules_path()
    with _RULES_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        serializable = {
            user: [asdict(r) for r in rules] for user, rules in rules_map.items()
        }
        path.write_text(
            json.dumps(serializable, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )


def get_user_access_rules(username: str, rules_path: Path | None = None) -> list[AccessRule]:
    all_rules = load_all_access_rules(rules_path)
    for key, val in all_rules.items():
        if key.lower() == username.lower():
            return list(val)
    return []


def _set_user_access_rules(
    username: str,
    rules: list[AccessRule],
    rules_path: Path | None = None,
) -> None:
    all_rules = load_all_access_rules(rules_path)
    # Remove any case-variant duplicate key
    for existing in [k for k in all_rules if k.lower() == username.lower()]:
        del all_rules[existing]
    all_rules[username] = list(rules)
    save_all_access_rules(all_rules, rules_path)


def _create_desktop_shortcuts(desktop_dir: Path, items: list[tuple[str, str]]) -> None:
    """Create/update Desktop .lnk shortcuts via WScript.Shell (PowerShell UTF-16LE Base64)."""
    if not items or not desktop_dir.exists():
        return
    payload = [
        {"lnk": str(desktop_dir / fname), "target": target}
        for fname, target in items
    ]
    ps_script = f"""
$items = ConvertFrom-Json -InputObject {_ps_quote(json.dumps(payload, ensure_ascii=False))}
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
    $sc.Description = 'Доступ к папке (ServerPanel)'
    $sc.Save()
}}
"""
    _run_powershell(ps_script, timeout=25.0)


def _remove_rule_shortcuts(desktop_dir: Path, rule: AccessRule) -> None:
    """Remove both read and full shortcut name variants for a rule from Desktop."""
    if not desktop_dir.exists():
        return
    for lvl in (LEVEL_READ, LEVEL_FULL):
        variant = AccessRule(path=rule.path, level=lvl, shortcut=True)
        lnk = desktop_dir / variant.shortcut_filename()
        if lnk.is_file():
            try:
                lnk.unlink()
            except Exception:
                pass


def _is_inheritance_disabled(path_str: str) -> bool:
    script = f"(Get-Acl -LiteralPath {_ps_quote(path_str)}).AreAccessRulesProtected"
    try:
        return _run_powershell(script, timeout=10.0).strip().lower() == "true"
    except Exception:
        return False


def _grant_admins_and_bosses(path_str: str, disable_inheritance: bool = True) -> None:
    """Ensure SYSTEM, Administrators, Boss-X, and Boss-Y keep Full Control on path."""
    inh_flag = "/inheritance:d" if (disable_inheritance and not _is_inheritance_disabled(path_str)) else None
    cmd = ["icacls", path_str]
    if inh_flag:
        cmd.append(inh_flag)
    cmd.extend([
        "/grant:r", f"{SID_SYSTEM}:(OI)(CI)F",
        "/grant:r", f"{SID_ADMINS}:(OI)(CI)F",
    ])
    for boss in PERSONAL_DISK_ALLOWED_USERS:
        cmd.extend(["/grant:r", f"{boss}:(OI)(CI)F"])
    cmd.append("/Q")

    log_operation("icacls: " + " ".join(cmd))
    res = _run_hidden(cmd, timeout=25.0)
    if res.returncode != 0:
        # Fallback if Boss-X or Boss-Y doesn't exist on a dev PC
        base = ["icacls", path_str]
        if inh_flag:
            base.append(inh_flag)
        base.extend([
            "/grant:r", f"{SID_SYSTEM}:(OI)(CI)F",
            "/grant:r", f"{SID_ADMINS}:(OI)(CI)F",
            "/Q",
        ])
        _run_hidden(base, timeout=20.0)
        for boss in PERSONAL_DISK_ALLOWED_USERS:
            _run_hidden(["icacls", path_str, "/grant:r", f"{boss}:(OI)(CI)F", "/Q"], timeout=15.0)


def apply_base_server_isolation(
    config: ConfigManager,
    on_progress: Callable[[str, float], None] | None = None,
) -> list[str]:
    r"""
    Apply Default-Deny base isolation across all non-C data drives (D:\, E:\, F:\, ...)
    and standard C:\ data folders (Yandex.Disk, Yandex.Disk-Personal, Shared, Projects, AI-Env, Data).
    NEVER touches system/program directories (Windows, Program Files, ProgramData, PRO100, AMD, Temp).
    """
    logs: list[str] = []
    targets: list[tuple[str, str]] = []  # (path, kind: 'personal' | 'data')

    personal_path = str(config.get("personal_disk_path") or r"C:\Yandex.Disk-Personal")
    if Path(personal_path).is_dir():
        targets.append((os.path.normpath(personal_path), "personal"))

    # Data drives other than C:\
    for part in psutil.disk_partitions(all=False):
        mp = part.mountpoint
        if re.match(r"^[D-Zd-z]:\\$", mp) and Path(mp).exists():
            if "cdrom" not in (part.opts or "").lower():
                targets.append((mp[0].upper() + ":\\", "data"))

    # Standard data root folders on C:\
    seen_lower = {t[0].lower() for t in targets}
    for folder_str in DEFAULT_DATA_FOLDERS_C:
        norm = os.path.normpath(folder_str)
        if norm.lower() in seen_lower:
            continue
        if Path(norm).is_dir() and not _is_protected_system_path(norm):
            targets.append((norm, "data"))
            seen_lower.add(norm.lower())

    if not targets:
        return ["Не найдено дополнительных дисков или папок данных для базовой изоляции."]

    total = len(targets)
    for idx, (target_path, kind) in enumerate(targets, start=1):
        if on_progress:
            on_progress(f"Изоляция ({idx}/{total}): {target_path}...", idx / total)

        if kind == "personal":
            p_logs = apply_personal_disk_permissions(target_path, create_if_missing=False)
            logs.extend(p_logs)
            continue

        # Close data root/drive to Users (Traverse + ReadAttributes only, no ListDirectory, no inheritance)
        # while granting explicit Full Control to SYSTEM, Admins, Boss-X, Boss-Y
        cmd1 = ["icacls", target_path, "/inheritance:r", "/Q"]
        log_operation("icacls: " + " ".join(cmd1))
        _run_hidden(cmd1, timeout=25.0)

        _run_hidden(["icacls", target_path, "/remove", SID_USERS, "/Q"], timeout=15.0)
        _run_hidden(["icacls", target_path, "/remove", SID_AUTH_USERS, "/Q"], timeout=15.0)

        _grant_admins_and_bosses(target_path, disable_inheritance=False)

        cmd_trav = ["icacls", target_path, "/grant:r", f"{SID_USERS}:(X,RA,REA)", "/Q"]
        log_operation("icacls: " + " ".join(cmd_trav))
        res_t = _run_hidden(cmd_trav, timeout=20.0)
        if res_t.returncode == 0:
            logs.append(f"✓ Изолирован: {target_path} (Boss-X/Boss-Y: F, Users: только проход)")
        else:
            err = (res_t.stderr or res_t.stdout or "").strip()
            logs.append(f"⚠ {target_path}: {err}")

    if on_progress:
        on_progress("Базовая изоляция сервера завершена.", 1.0)
    return logs


def apply_user_whitelist(
    username: str,
    new_rules: list[AccessRule],
    personal_disk_path: str | Path | None = None,
    rules_path: Path | None = None,
    desktop_override: Path | None = None,
    apply_ntfs: bool = True,
    on_progress: Callable[[str, float], None] | None = None,
) -> tuple[int, int, list[str]]:
    """
    Apply full whitelist for `username`:
      - Enforces hardcoded personal disk guardrail & protects system directories.
      - Revokes NTFS rights + removes Desktop shortcuts for any removed rules.
      - Grants (OI)(CI)RX or (OI)(CI)M via icacls for each active rule.
      - Creates/removes Desktop .lnk shortcuts cleanly.
      - Saves updated whitelist to %ProgramData%\\ServerPanel\\access_rules.json.
    Returns (active_folders_count, shortcuts_created_count, logs).
    """
    # Deduplicate by normalized path (last wins)
    dedup: dict[str, AccessRule] = {}
    for rule in new_rules:
        norm = rule.normalized_path()
        if _is_protected_system_path(norm):
            raise WindowsSystemError(
                f"Нельзя менять права на системную папку Windows: {norm}"
            )
        assert_personal_disk_guardrail(norm, username, personal_disk_path)
        dedup[norm.lower()] = AccessRule(
            path=norm,
            level=rule.level if rule.level in (LEVEL_READ, LEVEL_FULL) else LEVEL_READ,
            shortcut=bool(rule.shortcut),
        )

    cleaned_rules = list(dedup.values())
    old_rules = get_user_access_rules(username, rules_path)
    desktop_dir = desktop_override or Path(f"C:\\Users\\{username}\\Desktop")
    desktop_exists = desktop_dir.exists()

    logs: list[str] = []
    new_keys = {r.normalized_path().lower() for r in cleaned_rules}
    removed_rules = [r for r in old_rules if r.normalized_path().lower() not in new_keys]

    total_ops = max(1, len(removed_rules) + len(cleaned_rules))
    done_ops = 0

    # 1. Revoke removed rules
    for rem in removed_rules:
        done_ops += 1
        norm = rem.normalized_path()
        if on_progress:
            on_progress(f"Снятие доступа: {norm}...", done_ops / total_ops)
        if apply_ntfs and Path(norm).exists():
            cmd = ["icacls", norm, "/remove:g", username, "/Q"]
            log_operation("icacls: " + " ".join(cmd))
            _run_hidden(cmd, timeout=20.0)
        _remove_rule_shortcuts(desktop_dir, rem)
        logs.append(f"✕ Снят доступ: {norm}")

    # 2. Apply active rules + collect shortcuts to create
    shortcuts_to_create: list[tuple[str, str]] = []
    for rule in cleaned_rules:
        done_ops += 1
        norm = rule.normalized_path()
        if on_progress:
            on_progress(f"Выдача прав: {norm}...", done_ops / total_ops)

        if not Path(norm).exists():
            logs.append(f"⚠ Папка не найдена (пропущено): {norm}")
            continue

        if apply_ntfs:
            _grant_admins_and_bosses(norm, disable_inheritance=True)
            perm_code = "(OI)(CI)M" if rule.level == LEVEL_FULL else "(OI)(CI)RX"
            cmd = ["icacls", norm, "/grant:r", f"{username}:{perm_code}", "/Q"]
            log_operation("icacls: " + " ".join(cmd))
            res = _run_hidden(cmd, timeout=25.0)
            if res.returncode != 0:
                err = (res.stderr or res.stdout or "").strip()
                raise WindowsSystemError(f"Ошибка icacls для {norm} ({username}): {err}")

        # Remove opposite-mode shortcut if level changed
        _remove_rule_shortcuts(desktop_dir, rule)
        if rule.shortcut and desktop_exists:
            shortcuts_to_create.append((rule.shortcut_filename(), norm))

        lvl_txt = "Чтение и запись (M)" if rule.level == LEVEL_FULL else "Только чтение (RX)"
        logs.append(f"✓ {norm} → {lvl_txt}")

    # 3. Create Desktop shortcuts in one fast batch
    if shortcuts_to_create:
        _create_desktop_shortcuts(desktop_dir, shortcuts_to_create)
        logs.append(f"↳ Создано/обновлено ярлыков на рабочем столе: {len(shortcuts_to_create)}")
    elif any(r.shortcut for r in cleaned_rules) and not desktop_exists:
        logs.append(f"↳ Профиль {username} ещё не создан (Desktop отсутствует) — ярлыки будут созданы после входа")

    _set_user_access_rules(username, cleaned_rules, rules_path)
    if on_progress:
        on_progress("Права доступа успешно применены.", 1.0)
    return len(cleaned_rules), len(shortcuts_to_create), logs


def clone_user_access(
    donor_username: str,
    target_username: str,
    personal_disk_path: str | Path | None = None,
    rules_path: Path | None = None,
    desktop_override: Path | None = None,
    apply_ntfs: bool = True,
    on_progress: Callable[[str, float], None] | None = None,
) -> tuple[int, int, list[str]]:
    """
    Replace `target_username`'s whitelist with an exact copy of `donor_username`'s rules,
    apply NTFS permissions via icacls, and synchronize Desktop shortcuts.
    """
    donor_rules = get_user_access_rules(donor_username, rules_path)
    cloned = [AccessRule(path=r.path, level=r.level, shortcut=r.shortcut) for r in donor_rules]
    log_operation(
        f"Клонирование прав доступа: {donor_username} -> {target_username} ({len(cloned)} папок)"
    )
    return apply_user_whitelist(
        username=target_username,
        new_rules=cloned,
        personal_disk_path=personal_disk_path,
        rules_path=rules_path,
        desktop_override=desktop_override,
        apply_ntfs=apply_ntfs,
        on_progress=on_progress,
    )


def _write_instruction_txt(dest_dir: Path, username: str, server_ip: str, wg_files: list[str]) -> None:
    wg_note = (
        f"1. Установите WireGuard и импортируйте файл: {', '.join(wg_files)}\n"
        "2. Нажмите «Подключить» в WireGuard.\n"
        if wg_files
        else "1. Если вы работаете удалённо, подключите ваш профиль WireGuard (файл .conf).\n"
    )
    text = (
        f"Инструкция по подключению к рабочему серверу — {username}\n"
        "========================================================\n\n"
        f"Ваш логин:  {username}\n"
        f"Сервер RDP: {server_ip}\n\n"
        "Порядок входа:\n"
        f"{wg_note}"
        f"3. Запустите файл «{username}.rdp» двойным кликом.\n"
        "4. Введите ваш пароль, полученный от руководителя.\n"
    )
    (dest_dir / "Инструкция.txt").write_text(text, encoding="utf-8")


@dataclass
class ExportResult:
    username: str
    export_dir: Path
    rdp_exported: bool
    wg_files: list[str]
    warnings: list[str]


def export_employee_access(
    username: str,
    dest_parent_dir: Path | str,
    config: ConfigManager,
) -> ExportResult:
    """
    Export employee's .conf (WireGuard), .rdp (RDP), and Инструкция.txt into
    `<dest_parent_dir>/<username>/`. Auto-generates .rdp if missing; warns clearly if .conf is missing.
    """
    src_dir = config.get_employee_dir(username)
    src_dir.mkdir(parents=True, exist_ok=True)

    target_dir = Path(dest_parent_dir) / username
    target_dir.mkdir(parents=True, exist_ok=True)

    warnings: list[str] = []
    server_ip = str(config.get("server_ip") or "192.168.1.110")

    # 1. RDP file (copy existing or auto-generate cleanly)
    src_rdp = src_dir / f"{username}.rdp"
    if not src_rdp.is_file():
        generate_rdp_file(src_dir, username, server_ip)
    shutil.copy2(src_rdp, target_dir / f"{username}.rdp")

    # 2. WireGuard .conf files (copy all *.conf from employee directory)
    wg_copied: list[str] = []
    conf_files = sorted(src_dir.glob("*.conf"))
    if conf_files:
        for cf in conf_files:
            shutil.copy2(cf, target_dir / cf.name)
            wg_copied.append(cf.name)
    else:
        warnings.append(
            f"Для «{username}» не найден файл WireGuard (.conf) в {src_dir}. "
            "Выгружены только .rdp и Инструкция.txt."
        )

    # 3. Instruction file
    _write_instruction_txt(target_dir, username, server_ip, wg_copied)
    log_operation(
        f"Экспорт доступов {username} -> {target_dir} (RDP: да, WG: {wg_copied or 'нет'})"
    )

    return ExportResult(
        username=username,
        export_dir=target_dir,
        rdp_exported=True,
        wg_files=wg_copied,
        warnings=warnings,
    )


def export_all_employees_access(
    usernames: list[str],
    dest_parent_dir: Path | str,
    config: ConfigManager,
) -> tuple[Path, list[ExportResult]]:
    """
    Export all employees into `<dest_parent_dir>/ServerPanel_Access_YYYY-MM-DD/<username>/`.
    """
    date_tag = datetime.now().strftime("%Y-%m-%d")
    batch_dir = Path(dest_parent_dir) / f"ServerPanel_Access_{date_tag}"
    batch_dir.mkdir(parents=True, exist_ok=True)

    results: list[ExportResult] = []
    for user in usernames:
        results.append(export_employee_access(user, batch_dir, config))
    return batch_dir, results
