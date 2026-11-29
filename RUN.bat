@echo off
cd /d "%~dp0"
echo Running RGR pipeline... logs in run.log, status in STATUS.txt
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0orchestrator.ps1"
echo.
echo ===== PIPELINE FINISHED (see STATUS.txt) =====
pause
