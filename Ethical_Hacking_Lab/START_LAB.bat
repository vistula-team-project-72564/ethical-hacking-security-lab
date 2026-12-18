@echo off
setlocal
cd /d "%~dp0"
title Web Application Security Lab
where py >nul 2>nul
if not errorlevel 1 (
    py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
    if not errorlevel 1 (
        py -3 server.py
        goto end
    )
)
where python >nul 2>nul
if not errorlevel 1 (
    python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
    if not errorlevel 1 (
        python server.py
        goto end
    )
)
echo Python 3.10 or newer is required.
echo Install Python from https://www.python.org/downloads/
echo Then open START_LAB.bat again.
:end
pause
