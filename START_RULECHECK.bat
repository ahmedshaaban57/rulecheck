@echo off
rem RuleCheck one-click start. Double-click this file. Needs Python 3.10 or newer; nothing else to install.
rem "START_RULECHECK.bat --check" only looks for Python and exits (0 = found, 1 = not found); it starts no server.
setlocal EnableExtensions
cd /d "%~dp0"
if errorlevel 1 (
  echo Could not open the RuleCheck folder: "%~dp0"
  pause
  exit /b 1
)

set "PY="
set "PYARGS="
call :try py -3
if not defined PY call :try python
if not defined PY call :try python3

if not defined PY (
  echo.
  echo Python 3.10 or newer is needed. Download it from https://www.python.org/downloads/windows/
  echo and tick "Add python.exe to PATH", then double-click START_RULECHECK.bat again.
  echo.
  if /i "%~1"=="--check" exit /b 1
  choice /c YN /m "Open the download page now"
  if not errorlevel 2 start "" "https://www.python.org/downloads/windows/"
  pause
  exit /b 1
)

if /i "%~1"=="--check" (
  echo Python found: %PY% %PYARGS%
  exit /b 0
)

set "MARK=%LOCALAPPDATA%\rulecheck\first-run.done"
if not exist "%MARK%" (
  echo.
  echo Welcome to RuleCheck. It checks a firewall change before you make it.
  echo There is nothing to install or set up: no pip, no network, no admin rights.
  echo RuleCheck will open a page in your web browser. Your configs never leave this computer.
  echo.
  mkdir "%LOCALAPPDATA%\rulecheck" >nul 2>&1
  echo done> "%MARK%"
)

echo Starting RuleCheck... a page opens in your web browser. If it does not, open the address printed below.
echo Close this window to stop RuleCheck.
echo.
%PY% %PYARGS% -m rulecheck web
if errorlevel 1 (
  echo.
  echo RuleCheck stopped with an error ^(see the message above^).
  pause
  exit /b 1
)
exit /b 0

:try
rem Usage: call :try <command> [args]. Sets PY and PYARGS when that command runs Python 3.10 or newer.
rem A Microsoft Store alias stub fails to run here, so it is skipped.
%* -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
if errorlevel 1 exit /b 0
set "PY=%~1"
shift
set "PYARGS=%1"
exit /b 0
