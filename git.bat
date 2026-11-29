@echo off
cd /d "%~dp0"
echo Committing and pushing to GitHub...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0git.ps1"
echo ===== GIT FINISHED (see gitpush.log) =====
timeout /t 4
