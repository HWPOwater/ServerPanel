<#
.SYNOPSIS
    Мастер настройки фоновой синхронизации второго личного Яндекс Диска (smark) через rclone.
    Создаёт папку C:\Yandex.Disk-Personal, изолирует права NTFS строго для Boss-X и Boss-Y
    и настраивает задачу планировщика Windows от имени SYSTEM при старте системы.
#>
param(
    [string]$TargetPath = "C:\Yandex.Disk-Personal",
    [string]$RemoteName = "smark_yadisk",
    [string]$ConfigDir  = "C:\ProgramData\ServerPanel"
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  ServerPanel v1.4 — Настройка личного Яндекс Диска (smark)" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Проверка прав администратора
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Host "[ОШИБКА] Запустите этот скрипт от имени Администратора." -ForegroundColor Red
    exit 1
}

# 2. Поиск или установка rclone
function Find-Rclone {
    $cmd = Get-Command "rclone.exe" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        "C:\rclone\rclone.exe",
        "C:\Program Files\rclone\rclone.exe",
        "$env:LOCALAPPDATA\Microsoft\WinGet\Links\rclone.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    return $null
}

$rcloneExe = Find-Rclone
if (-not $rcloneExe) {
    Write-Host "[!] rclone не найден на сервере." -ForegroundColor Yellow
    $ans = Read-Host "Попробовать установить rclone автоматически через winget? (Y/n)"
    if ($ans -eq "" -or $ans -match "^[YyДд]") {
        winget install -e --id Rclone.Rclone --accept-source-agreements --accept-package-agreements
        $rcloneExe = Find-Rclone
    }
    if (-not $rcloneExe) {
        Write-Host "[!] Установите rclone вручную с https://rclone.org/downloads/ (распакуйте в C:\rclone\rclone.exe)" -ForegroundColor Yellow
        Write-Host "    После этого запустите этот скрипт снова." -ForegroundColor Yellow
        exit 1
    }
}
Write-Host "[OK] Найден rclone: $rcloneExe" -ForegroundColor Green

# 3. Подготовка системного конфига (доступного для SYSTEM)
if (-not (Test-Path $ConfigDir)) {
    New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
}
$rcloneConfig = Join-Path $ConfigDir "rclone.conf"
icacls $ConfigDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /Q | Out-Null

# 4. Авторизация второго аккаунта Яндекс Диска (smark)
$existingRemotes = & $rcloneExe --config $rcloneConfig listremotes 2>$null
if ($existingRemotes -notcontains "${RemoteName}:") {
    Write-Host ""
    Write-Host "[Шаг 1] Авторизация аккаунта Яндекс Диска (smark)..." -ForegroundColor Cyan
    Write-Host "Сейчас откроется браузер — войдите в аккаунт smark и разрешите доступ rclone." -ForegroundColor Gray
    & $rcloneExe --config $rcloneConfig config create $RemoteName yandex
    $existingRemotes = & $rcloneExe --config $rcloneConfig listremotes 2>$null
    if ($existingRemotes -notcontains "${RemoteName}:") {
        Write-Host "[ОШИБКА] Не удалось настроить подключение '${RemoteName}'." -ForegroundColor Red
        exit 1
    }
}
Write-Host "[OK] Подключение '${RemoteName}:' настроено в $rcloneConfig" -ForegroundColor Green

# 5. Создание целевой папки и жёсткая изоляция прав (строго Boss-X и Boss-Y)
if (-not (Test-Path $TargetPath)) {
    New-Item -ItemType Directory -Path $TargetPath -Force | Out-Null
    Write-Host "[OK] Создана папка: $TargetPath" -ForegroundColor Green
}

Write-Host "[Шаг 2] Изоляция прав NTFS (только SYSTEM, Администраторы, Boss-X, Boss-Y)..." -ForegroundColor Cyan
icacls $TargetPath /inheritance:r /Q | Out-Null
icacls $TargetPath /remove "*S-1-5-32-545" /Q 2>$null | Out-Null
icacls $TargetPath /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "Boss-X:(OI)(CI)F" /grant:r "Boss-Y:(OI)(CI)F" /Q | Out-Null
Write-Host "[OK] Права NTFS применены." -ForegroundColor Green

# 6. Выбор режима синхронизации
Write-Host ""
Write-Host "Выберите режим работы второго диска:" -ForegroundColor Cyan
Write-Host "  [1] Фоновая двусторонняя синхронизация каждые 5 минут (rclone bisync) — РЕКОМЕНДУЕТСЯ"
Write-Host "  [2] Виртуальное монтирование (rclone mount, требуется установленный WinFsp)"
$mode = Read-Host "Ваш выбор (1 или 2, по умолчанию 1)"
if ([string]::IsNullOrWhiteSpace($mode)) { $mode = "1" }

$taskName = "Smark-YandexDisk-Sync"
$logFile  = Join-Path $ConfigDir "smark_rclone.log"

# Удаляем старую задачу, если уже была
schtasks /delete /tn $taskName /f 2>$null | Out-Null

if ($mode -eq "2") {
    Write-Host "[Шаг 3] Настройка задачи монтирования при старте Windows (от SYSTEM)..." -ForegroundColor Cyan
    $args = "mount `"${RemoteName}:`" `"$TargetPath`" --config `"$rcloneConfig`" --vfs-cache-mode full --dir-cache-time 60s --log-file `"$logFile`" --log-level INFO"
    $action    = New-ScheduledTaskAction -Execute $rcloneExe -Argument $args
    $trigger   = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
} else {
    Write-Host "[Шаг 3] Первичная инициализация двусторонней синхронизации (--resync)..." -ForegroundColor Cyan
    & $rcloneExe bisync "${RemoteName}:" "$TargetPath" --config "$rcloneConfig" --resync --create-empty-src-dirs --log-file "$logFile" --log-level INFO

    Write-Host "[Шаг 4] Регистрация задачи планировщика '$taskName' (от SYSTEM, каждые 5 минут)..." -ForegroundColor Cyan
    $args = "bisync `"${RemoteName}:`" `"$TargetPath`" --config `"$rcloneConfig`" --create-empty-src-dirs --conflict-resolve newer --log-file `"$logFile`" --log-level INFO"
    $action    = New-ScheduledTaskAction -Execute $rcloneExe -Argument $args
    $trigger1  = New-ScheduledTaskTrigger -AtStartup
    $trigger2  = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger @($trigger1, $trigger2) -Principal $principal -Settings $settings -Force | Out-Null
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  ГОТОВО! Задача '$taskName' создана и работает от SYSTEM." -ForegroundColor Green
Write-Host "  Папка: $TargetPath" -ForegroundColor Green
Write-Host "  Лог:   $logFile" -ForegroundColor Green
Write-Host "  Теперь откройте ServerPanel -> Яндекс Диск и нажмите" -ForegroundColor Green
Write-Host "  «Применить права и создать ярлыки»." -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
