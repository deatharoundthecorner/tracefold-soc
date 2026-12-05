@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 goto python
py -3 server.py --open --windows-live
goto end
:python
python server.py --open --windows-live
:end
if errorlevel 1 pause
