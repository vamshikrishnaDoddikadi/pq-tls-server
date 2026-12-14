@echo off
title PQ-TLS Server - Post-Quantum Demo
echo.
echo   ========================================
echo    PQ-TLS Server - Launching via WSL...
echo   ========================================
echo.
rem Runs scripts/build-and-run.sh from the folder this file is in.
wsl --cd "%~dp0." bash scripts/build-and-run.sh
pause
