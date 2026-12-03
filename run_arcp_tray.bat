@echo off
title ArcP Background Tray Launcher
cd /d "%~dp0"

set "PYW_BIN="
if exist ".venv\Scripts\pythonw.exe" (
    set "PYW_BIN=.venv\Scripts\pythonw.exe"
) else if exist "venv\Scripts\pythonw.exe" (
    set "PYW_BIN=venv\Scripts\pythonw.exe"
) else (
    for /f "delims=" %%P in ('where pythonw 2^>nul') do (
        if not defined PYW_BIN set "PYW_BIN=%%P"
    )
)

if defined PYW_BIN (
    start "" /b "%PYW_BIN%" main.py --daemon %*
    exit /b 0
)

echo [ArcP] pythonw.exe not found; falling back to console Python daemon mode...
python main.py --daemon %*
if errorlevel 1 (
    echo.
    echo ArcP exited with an error.
    pause
)
