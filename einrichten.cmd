@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\bereit" (
  echo Please run start.cmd first.
  exit /b 1
)
if "%~1"=="" (
  ".venv\Scripts\python.exe" plug_einrichten.py einrichten
) else (
  ".venv\Scripts\python.exe" plug_einrichten.py %*
)
exit /b %errorlevel%
