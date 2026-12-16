@echo off
echo Starting vijayshark Web Server and Live Capture Bridge...
set PY_CMD=python
if exist "C:\Users\ADMIN\miniconda3\python.exe" set PY_CMD="C:\Users\ADMIN\miniconda3\python.exe"
%PY_CMD% "%~dp0vijayshark_agent.py"
pause
