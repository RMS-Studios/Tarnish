@echo off
rem Tarnish launcher: double-click to choose the desktop app or the command line.
rem   Tarnish.cmd gui [file]     Tarnish.cmd cli [command...]
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\launch.ps1" %*
