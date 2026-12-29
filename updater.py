"""GitHub Releases auto-updater for ServerPanel.exe."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import requests

from version import APP_VERSION, GITHUB_REPO
from windows_manager import CREATE_NO_WINDOW


class UpdateError(Exception):
    """Raised when checking or applying an update fails."""


@dataclass(frozen=True)
class ReleaseInfo:
    version: str
    title: str
    changelog: str
    download_url: str
    asset_size: int


def parse_version(tag: str) -> tuple[int, ...]:
    """Parse version string like 'v1.2.3' into comparable integer tuple (1, 2, 3)."""
    nums = re.findall(r"\d+", tag or "")
    return tuple(int(n) for n in nums) if nums else (0,)


def is_newer_version(remote_tag: str, current_tag: str = APP_VERSION) -> bool:
    """Return True if remote_tag is strictly newer than current_tag."""
    r = parse_version(remote_tag)
    c = parse_version(current_tag)
    max_len = max(len(r), len(c))
    r_padded = r + (0,) * (max_len - len(r))
    c_padded = c + (0,) * (max_len - len(c))
    return r_padded > c_padded


def check_for_update(timeout: float = 6.0) -> ReleaseInfo | None:
    """
    Query GitHub Releases API for the latest release.
    Returns ReleaseInfo if a newer version with ServerPanel.exe is available, else None.
    """
    url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"ServerPanel/{APP_VERSION}",
    }
    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
    except requests.RequestException as exc:
        raise UpdateError(f"Нет связи с сервером обновлений: {exc}") from exc

    if resp.status_code == 404:
        return None
    if resp.status_code >= 400:
        raise UpdateError(f"Ошибка проверки обновлений (HTTP {resp.status_code}).")

    try:
        data = resp.json()
    except ValueError as exc:
        raise UpdateError("Некорректный ответ сервера обновлений.") from exc

    tag = str(data.get("tag_name") or "").strip()
    if not tag or not is_newer_version(tag, APP_VERSION):
        return None

    assets = data.get("assets") or []
    download_url = ""
    asset_size = 0
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "").lower()
        if name.endswith(".exe"):
            download_url = str(asset.get("browser_download_url") or "")
            asset_size = int(asset.get("size") or 0)
            break

    if not download_url:
        return None

    title = str(data.get("name") or f"ServerPanel {tag}").strip()
    changelog = str(data.get("body") or "Улучшения стабильности и новые возможности.").strip()

    return ReleaseInfo(
        version=tag,
        title=title,
        changelog=changelog,
        download_url=download_url,
        asset_size=asset_size,
    )


def cleanup_leftover_update_files() -> None:
    """Remove any leftover staging files next to the running exe after an update."""
    if not getattr(sys, "frozen", False):
        return
    try:
        current_exe = Path(sys.executable).resolve()
        exe_dir = current_exe.parent
        for name in ("ServerPanel_update.exe", "ServerPanel_new.exe", "ServerPanel.exe.old", "_sp_updater.bat"):
            leftover = exe_dir / name
            if leftover.is_file() and leftover != current_exe:
                try:
                    leftover.unlink()
                except Exception:
                    pass
    except Exception:
        pass


def download_and_prepare_update(
    release: ReleaseInfo,
    on_progress: Callable[[float, str], None] | None = None,
) -> Path:
    """
    Download the new ServerPanel.exe directly into the application's own directory
    (which is excluded in Windows Defender) rather than %TEMP%.
    Returns path to the downloaded staging .exe file.
    """
    if not getattr(sys, "frozen", False):
        raise UpdateError(
            "Автообновление работает только в собранном ServerPanel.exe "
            "(сейчас запущен исходный Python-скрипт)."
        )

    current_exe = Path(sys.executable).resolve()
    exe_dir = current_exe.parent
    staging_name = (
        "ServerPanel_new.exe"
        if current_exe.name.lower() == "serverpanel_update.exe"
        else "ServerPanel_update.exe"
    )
    staging_exe = exe_dir / staging_name

    try:
        with requests.get(
            release.download_url,
            stream=True,
            timeout=20.0,
            headers={"User-Agent": f"ServerPanel/{APP_VERSION}"},
        ) as resp:
            resp.raise_for_status()
            total = int(resp.headers.get("content-length") or release.asset_size or 0)
            downloaded = 0

            with staging_exe.open("wb") as fh:
                for chunk in resp.iter_content(chunk_size=128 * 1024):
                    if not chunk:
                        continue
                    fh.write(chunk)
                    downloaded += len(chunk)
                    if on_progress and total > 0:
                        frac = min(1.0, downloaded / total)
                        mb_done = downloaded / (1024 * 1024)
                        mb_tot = total / (1024 * 1024)
                        on_progress(frac, f"Скачивание: {mb_done:.1f} / {mb_tot:.1f} МБ ({frac * 100:.0f}%)")
    except Exception as exc:
        try:
            if staging_exe.exists():
                staging_exe.unlink()
        except Exception:
            pass
        raise UpdateError(f"Не удалось скачать обновление: {exc}") from exc

    if not staging_exe.exists() or staging_exe.stat().st_size < 1_000_000:
        raise UpdateError("Скачанный файл обновления повреждён или неполный.")

    return staging_exe


def _build_clean_env() -> dict[str, str]:
    """Return process environment stripped of PyInstaller onefile internal variables (_PYI_*, _MEI*)."""
    return {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(("_PYI_", "_MEI"))
    }


def _is_dedicated_install_dir(install_dir: Path) -> bool:
    """
    Return True only if install_dir is a dedicated ServerPanel folder (e.g. C:\\ServerPanel),
    NOT a shared user folder like Desktop, Downloads, Documents, or drive root.
    """
    norm = str(install_dir.resolve()).rstrip("\\").lower()
    if len(norm) <= 3:  # Drive root like C:
        return False
    name = install_dir.name.lower()
    unsafe_names = {
        "desktop",
        "рабочий стол",
        "downloads",
        "загрузки",
        "documents",
        "документы",
        "users",
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "temp",
    }
    if name in unsafe_names:
        return False
    return "serverpanel" in name


def _build_updater_ps1(
    pid: int,
    install_dir: Path,
    target_exe: Path,
    staging_exe: Path,
    clean_install_dir: bool,
) -> str:
    """Generate external PowerShell updater script executed from %TEMP%."""
    def _q(val: str) -> str:
        return "'" + val.replace("'", "''") + "'"

    clean_flag = "$true" if clean_install_dir else "$false"
    return f"""$ErrorActionPreference = 'SilentlyContinue'

# 1. Strip all PyInstaller onefile environment variables before launching new exe
Get-ChildItem Env: | Where-Object {{ $_.Name -like '_PYI_*' -or $_.Name -like '_MEI*' }} | ForEach-Object {{
    Remove-Item "Env:$($_.Name)" -ErrorAction SilentlyContinue
}}

$oldPid      = {pid}
$installDir  = {_q(str(install_dir))}
$targetExe   = {_q(str(target_exe))}
$stagingExe  = {_q(str(staging_exe))}
$cleanDir    = {clean_flag}
$selfScript  = $MyInvocation.MyCommand.Path

# 2. Wait up to 5 seconds (10 x 500ms) for old process to exit gracefully
for ($i = 0; $i -lt 10; $i++) {{
    $p = Get-Process -Id $oldPid -ErrorAction SilentlyContinue
    if (-not $p) {{ break }}
    Start-Sleep -Milliseconds 500
}}

# 3. Force-kill entire process tree if still alive + control kill by image name
if (Get-Process -Id $oldPid -ErrorAction SilentlyContinue) {{
    & taskkill.exe /F /T /PID $oldPid 2>$null | Out-Null
}}
if (Get-Process -Name 'ServerPanel' -ErrorAction SilentlyContinue) {{
    & taskkill.exe /F /IM ServerPanel.exe 2>$null | Out-Null
}}

# 4. Wait until target ServerPanel.exe file lock is fully released (up to 10 x 500ms)
$unlocked = $false
for ($attempt = 0; $attempt -lt 10; $attempt++) {{
    if (-not (Test-Path -LiteralPath $targetExe)) {{
        $unlocked = $true
        break
    }}
    try {{
        Remove-Item -LiteralPath $targetExe -Force -ErrorAction Stop
        $unlocked = $true
        break
    }} catch {{
        Start-Sleep -Milliseconds 500
    }}
}}

if (-not $unlocked) {{
    # Last resort: kill again and retry once
    & taskkill.exe /F /IM ServerPanel.exe 2>$null | Out-Null
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $targetExe -Force -ErrorAction SilentlyContinue
}}

# 5. Clean old program files in install directory (NEVER touches %ProgramData%\\ServerPanel)
if ($cleanDir) {{
    Get-ChildItem -LiteralPath $installDir -Force -ErrorAction SilentlyContinue | ForEach-Object {{
        if ($_.FullName.ToLower() -ne $stagingExe.ToLower()) {{
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }}
    }}
}} else {{
    # Non-dedicated folder (e.g. Desktop): remove only ServerPanel leftovers, never user files
    $leftoverPatterns = @('ServerPanel*.exe', 'ServerPanel*.old', '_sp_updater.bat')
    foreach ($pat in $leftoverPatterns) {{
        Get-ChildItem -LiteralPath $installDir -Filter $pat -File -ErrorAction SilentlyContinue | ForEach-Object {{
            if ($_.FullName.ToLower() -ne $stagingExe.ToLower()) {{
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
            }}
        }}
    }}
}}

# 6. Place new ServerPanel.exe in target location
$moved = $false
for ($m = 0; $m -lt 10; $m++) {{
    try {{
        Move-Item -LiteralPath $stagingExe -Destination $targetExe -Force -ErrorAction Stop
        $moved = $true
        break
    }} catch {{
        Start-Sleep -Milliseconds 500
    }}
}}

# 7. Launch updated ServerPanel.exe detached
if ($moved -and (Test-Path -LiteralPath $targetExe)) {{
    Start-Process -FilePath $targetExe -WorkingDirectory $installDir
}}

# 8. Delete this updater script from %TEMP%
if ($selfScript -and (Test-Path -LiteralPath $selfScript)) {{
    Remove-Item -LiteralPath $selfScript -Force -ErrorAction SilentlyContinue
}}
"""


def launch_updater_and_replace(staging_exe: Path) -> None:
    """
    Copy/write the external updater script into %TEMP%, pass PID + install dir + staging exe,
    strip all _PYI_* / _MEI* env vars, and launch detached so this process can exit immediately.
    """
    current_exe = Path(sys.executable).resolve()
    install_dir = current_exe.parent
    pid = os.getpid()

    ps1_path = Path(tempfile.gettempdir()) / f"serverpanel_updater_{pid}.ps1"
    ps1_content = _build_updater_ps1(
        pid=pid,
        install_dir=install_dir,
        target_exe=current_exe,
        staging_exe=staging_exe.resolve(),
        clean_install_dir=_is_dedicated_install_dir(install_dir),
    )
    # UTF-8 with BOM so Windows PowerShell 5.1 handles Cyrillic paths accurately
    ps1_path.write_bytes(b"\xef\xbb\xbf" + ps1_content.encode("utf-8"))

    creation_flags = CREATE_NO_WINDOW | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    subprocess.Popen(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            str(ps1_path),
        ],
        env=_build_clean_env(),
        creationflags=creation_flags,
        close_fds=True,
    )
