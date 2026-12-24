@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\ready" (
  echo Please run start.cmd first.
  exit /b 1
)
if "%~1"=="" (
  ".venv\Scripts\python.exe" plug_setup.py setup
) else (
  ".venv\Scripts\python.exe" plug_setup.py %*
)
exit /b %errorlevel%
