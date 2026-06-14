@echo off
setlocal
node "%~dp0convert-rhm-to-sspm.js" %*
if errorlevel 1 pause
