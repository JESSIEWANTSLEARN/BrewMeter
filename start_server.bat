@echo off
cd /d "%~dp0"
echo Starting BrewMeter Web Server on http://0.0.0.0:3000 ...
python app.py
pause
