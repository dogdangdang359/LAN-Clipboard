@echo off
title LAN Clipboard - Build

cd /d "%~dp0"

echo ==============================
echo   LAN Clipboard - PyInstaller Build
echo ==============================
echo.

REM Check Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python not found!
    pause
    exit /b 1
)

REM Install dependencies
echo [1/3] Installing dependencies...
pip install cryptography pyinstaller -q
if %errorlevel% neq 0 (
    echo [ERROR] Failed to install dependencies
    pause
    exit /b 1
)

REM Clean old build
echo [2/3] Cleaning old build...
rmdir /s /q build 2>nul
rmdir /s /q dist 2>nul

REM Build
echo [3/3] Building EXE...
pyinstaller --clean --distpath dist --workpath build lan_clipboard.spec

if %errorlevel% equ 0 (
    echo.
    echo ==============================
    echo   BUILD SUCCESS!
    echo   EXE: dist\LAN-Clipboard.exe
    echo ==============================
) else (
    echo.
    echo [ERROR] Build failed! Check output above.
)

pause