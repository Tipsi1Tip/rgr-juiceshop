@echo off
cd /d "%~dp0"
echo Re-running regression tests...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0retest.ps1"
echo ===== RETEST FINISHED =====
timeout /t 3
