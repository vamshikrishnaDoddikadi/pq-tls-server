@echo off
title PQ-TLS Server - Building with Post-Quantum Crypto
echo.
echo   ========================================
echo    Building liboqs + PQ-TLS Server in WSL
echo    This may take a few minutes first time
echo   ========================================
echo.
rem Runs scripts/build-and-run.sh from the folder this file is in.
wsl --cd "%~dp0." bash scripts/build-and-run.sh
pause
