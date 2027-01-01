@echo off
setlocal
cd /d "%~dp0"
title Linkscope - Local URL Scanner
python -B -S website.py --port 0 --open
if errorlevel 1 pause
