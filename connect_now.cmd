@echo off
setlocal
cd /d "%~dp0"

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_once.ps1" -VerboseLog
set "code=%errorlevel%"

echo.
echo Exit code: %code%
echo Log file: %~dp0logs\autoconnect.log
if not "%code%"=="0" (
  echo.
  echo Connection did not finish successfully. Run diagnose.cmd and send the latest log lines.
)
echo.
echo Press any key to close this window.
pause >nul
exit /b %code%
