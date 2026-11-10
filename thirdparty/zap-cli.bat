@echo off
setlocal
set "PATH=%~dp0jre\bin;%PATH%"
cd /d "%~dp0ZAP_2.17.0"
call "%~dp0ZAP_2.17.0\zap.bat" %*
endlocal
