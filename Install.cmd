@echo off
rem Installs or updates ZeroTier Sentinel. Double-click this file.
rem It only starts setup.ps1 from the same folder; Windows then asks once for
rem administrator permission. Anything you add after the name is passed on,
rem for example:  Install.cmd -Advisor   or   Install.cmd -Uninstall
setlocal
if not exist "%~dp0setup.ps1" (
    echo setup.ps1 is not next to this file. Unpack the whole zip first, then run Install.cmd again.
    pause
    exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
exit /b %ERRORLEVEL%
