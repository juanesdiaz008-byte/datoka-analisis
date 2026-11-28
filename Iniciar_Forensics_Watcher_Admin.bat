@echo off
cd /d "%~dp0"
color 0A
title DAKOTA - Revisor Forense
python "%~dp0forensics_watcher.py"
pause
