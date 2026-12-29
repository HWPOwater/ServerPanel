@echo off
chcp 65001 >nul
echo ============================================
echo   ServerPanel — Сборка ServerPanel.exe
echo ============================================
echo.

python -m pip install --upgrade customtkinter psutil requests cryptography pillow pyinstaller
if %errorlevel% neq 0 (
    echo [ОШИБКА] Не удалось установить зависимости.
    pause
    exit /b 1
)

python generate_assets.py
if %errorlevel% neq 0 (
    echo [ОШИБКА] Не удалось сгенерировать иконки.
    pause
    exit /b 1
)

python -m PyInstaller ^
    --noconfirm ^
    --clean ^
    --noupx ^
    --noconsole ^
    --onefile ^
    --uac-admin ^
    --name "ServerPanel" ^
    --icon "assets\icon.ico" ^
    --version-file "version_info.txt" ^
    --add-data "assets;assets" ^
    --add-data "setup_smark_rclone.ps1;." ^
    --collect-all customtkinter ^
    main.py

if %errorlevel% neq 0 (
    echo [ОШИБКА] Сборка PyInstaller завершилась с ошибкой.
    pause
    exit /b 1
)

echo.
echo [ГОТОВО] Файл собран: dist\ServerPanel.exe
pause
