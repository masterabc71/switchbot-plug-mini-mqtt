@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\ready" (
  echo Setting up the environment, this takes a moment the first time ...
  py -m venv .venv || goto failed
  ".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r requirements.txt || goto failed
  echo ok> ".venv\ready"
)
".venv\Scripts\python.exe" plug_test.py %*
exit /b %errorlevel%
:failed
echo Setup failed.
exit /b 1
