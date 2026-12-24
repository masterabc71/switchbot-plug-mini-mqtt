@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\bereit" (
  echo Setting up the environment, this takes a moment the first time ...
  py -m venv .venv || goto fehler
  ".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r requirements.txt || goto fehler
  echo ok> ".venv\bereit"
)
".venv\Scripts\python.exe" plug_test.py %*
exit /b %errorlevel%
:fehler
echo Setup failed.
exit /b 1
