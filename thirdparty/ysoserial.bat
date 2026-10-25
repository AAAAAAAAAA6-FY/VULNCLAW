@echo off
setlocal
set JRE=%~dp0BurpSuite V2026.7.3\jre\bin\java.exe
if not exist "%JRE%" set JRE=java
"%JRE%" -jar "%~dp0ysoserial\ysoserial-all.jar" %*
endlocal
