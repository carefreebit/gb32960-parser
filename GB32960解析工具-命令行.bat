@echo off
chcp 65001 >nul
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
    py "%~dp0gb32960_parser.py" %*
) else (
    python "%~dp0gb32960_parser.py" %*
)
if errorlevel 1 pause
