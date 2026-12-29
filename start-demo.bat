@echo off
rem First run: makes .venv and installs the parts (internet needed). Then masks a made-up log on this PC only.
if not exist "%~dp0requirements.lock" (echo Please extract the zip file first, then run this again. & pause & exit /b 1)
chcp 65001 >nul
pushd "%~dp0"
set "PYTHONUTF8=1"
if exist ".venv\ready.txt" goto run
set "PY="
for %%v in (3.13 3.12) do if not defined PY (py -%%v -c "" >nul 2>nul && set "PY=py -%%v")
if not defined PY (python -c "import sys; sys.exit(not (3,12) <= sys.version_info[:2] < (3,14))" >nul 2>nul && set "PY=python")
if not defined PY (echo Python 3.12 or 3.13 is required: https://www.python.org/downloads/ & pause & exit /b 1)
echo Preparing for the first time. This takes a few minutes...
%PY% -m venv .venv || (pause & exit /b 1)
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements.lock || (echo Installation failed. Check the internet connection and run this again. & pause & exit /b 1)
echo ok> ".venv\ready.txt"
:run
echo.
echo ===== BEFORE: examples\synthetic.log (made-up data) =====
type "examples\synthetic.log"
echo.
echo ===== AFTER: what a cloud AI would see =====
".venv\Scripts\python.exe" -m shield scan examples\synthetic.log
echo.
echo Nothing was sent anywhere.
pause
