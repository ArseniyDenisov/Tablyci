@echo off
cd /d "%~dp0"
echo Local table editor: http://localhost:8000
python server\app.py
pause
