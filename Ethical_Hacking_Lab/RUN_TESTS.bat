@echo off
setlocal
cd /d "%~dp0"
title Security Lab - Automated Regression Tests
where py >nul 2>nul
if not errorlevel 1 (
    py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
    if not errorlevel 1 (
        py -3 -m unittest -v test_lab
        goto end
    )
)
where python >nul 2>nul
if not errorlevel 1 (
    python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
    if not errorlevel 1 (
        python -m unittest -v test_lab
        goto end
    )
)
echo Python 3.10 or newer is required.
:end
pause
