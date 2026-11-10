@echo off
rem ysoserial launcher. 2026-11-10: bundled JRE at thirdparty\jre (OpenJDK 26.0.1).
rem Resolution order: %YSOSERIAL_JAVA% -> %~dp0jre\bin\java.exe -> PATH java.
rem Comments kept ASCII on purpose: UTF-8 CJK text is mis-decoded by cmd.exe
rem (GBK code page) and produced spurious "is not recognized" error lines.
setlocal
set JRE=%YSOSERIAL_JAVA%
if not defined JRE if exist "%~dp0jre\bin\java.exe" set JRE=%~dp0jre\bin\java.exe
if not defined JRE set JRE=java
"%JRE%" -jar "%~dp0ysoserial\ysoserial-all.jar" %*
endlocal
