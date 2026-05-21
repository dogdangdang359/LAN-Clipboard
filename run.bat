@echo off
chcp 65001 >nul
title LAN Clipboard v0.1

cd /d "%~dp0"

echo ==============================
echo   LAN Clipboard - MVP v0.1.0
echo ==============================
echo.
echo Starting...
echo.

python app.py

if %errorlevel% neq 0 (
    echo.
    echo Failed to start! Please check:
    echo   1. Is Python installed? (python --version)
    echo   2. Does the firewall allow this program network access?
    pause
)