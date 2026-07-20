@echo off
setlocal EnableExtensions
set "PWSH=C:\Program Files\PowerShell\7\pwsh.exe"
if not exist "%PWSH%" goto :missing_pwsh

"%PWSH%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-disk-sense.ps1" %*
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" goto :failed
endlocal & exit /b 0

:missing_pwsh
echo [Disk Sense] PowerShell 7 was not found:
echo %PWSH%
pause
endlocal & exit /b 1

:failed
echo.
echo [Disk Sense] Startup failed. Exit code: %EXIT_CODE%
pause
endlocal & exit /b %EXIT_CODE%
