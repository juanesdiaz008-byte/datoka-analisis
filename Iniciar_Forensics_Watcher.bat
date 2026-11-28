@echo off
title DAKOTA - Revisor Forense
cd /d "%~dp0"
color 0A

echo ==========================================================
echo                       DAKOTA
echo                   by Amsterdam
echo ==========================================================
echo.
choice /C SN /N /M "Deseas ejecutarlo como Administrador? [S/N]: "

if errorlevel 2 goto NORMAL
if errorlevel 1 goto ADMIN

:ADMIN
echo.
echo Solicitando permisos de Administrador...
powershell -NoProfile -Command "Start-Process -FilePath '%~dp0Iniciar_Forensics_Watcher_Admin.bat' -Verb RunAs"
exit /b

:NORMAL
echo.
echo Ejecutando sin privilegios de Administrador.
python "%~dp0forensics_watcher.py"
pause
exit /b
