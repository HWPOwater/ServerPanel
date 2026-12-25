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


def launch_updater_and_replace(staging_exe: Path) -> None:
    """
    Spawn a detached, silent .bat helper inside the application directory with cleaned environment
    (no _PYI_* / _MEI* vars) that waits for this process to exit, replaces ServerPanel.exe in place
    from staging_exe, removes staging_exe and itself, and relaunches ServerPanel.exe cleanly.
    """
    current_exe = Path(sys.executable).resolve()
    exe_dir = current_exe.parent
    bat_path = exe_dir / "_sp_updater.bat"

    bat_content = (
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        'for /f "delims==" %%V in (\'set _PYI_ 2^>nul\') do set "%%V="\r\n'
        'for /f "delims==" %%V in (\'set _MEI 2^>nul\') do set "%%V="\r\n'
        "timeout /t 2 /nobreak >nul\r\n"
        "set RETRIES=0\r\n"
        ":retry\r\n"
        f'move /Y "{staging_exe}" "{current_exe}" >nul 2>&1\r\n'
        "if %errorlevel% neq 0 (\r\n"
        "  set /a RETRIES+=1\r\n"
        "  if %RETRIES% lss 20 (\r\n"
        "    timeout /t 1 /nobreak >nul\r\n"
        "    goto retry\r\n"
        "  )\r\n"
        f'  del /F /Q "{staging_exe}" >nul 2>&1\r\n'
        '  del /F /Q "%~f0" >nul 2>&1\r\n'
        "  exit /b 1\r\n"
        ")\r\n"
        f'start "" /D "{exe_dir}" "{current_exe}"\r\n'
        'del /F /Q "%~f0" >nul 2>&1\r\n'
    )
    bat_path.write_text(bat_content, encoding="utf-8")

    creation_flags = CREATE_NO_WINDOW | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    subprocess.Popen(
        ["cmd.exe", "/c", str(bat_path)],
        env=_build_clean_env(),
        creationflags=creation_flags,
        close_fds=True,
    )
