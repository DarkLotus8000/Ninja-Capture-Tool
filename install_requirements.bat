@echo off
setlocal
py -3.15 -m pip install --upgrade -r "%~dp0requirements.txt" -r "%~dp0requirements-build.txt"
exit /b %errorlevel%
