@echo off
rem Tarnish: choose the desktop app or the command line.
rem   Tarnish.cmd          ask
rem   Tarnish.cmd gui      desktop app (optionally: Tarnish.cmd gui <file>)
rem   Tarnish.cmd cli      a command prompt where `tarnish` works
cd /d "%~dp0"
if /i "%~1"=="gui" goto gui
if /i "%~1"=="cli" goto cli

echo.
echo   Tarnish - a decompiler for Rust and Go
echo.
echo     1  Desktop app
echo     2  Command line
echo     Q  Quit
echo.
choice /c 12q /n /m "  Choose: "
if errorlevel 3 exit /b 0
if errorlevel 2 goto cli

:gui
start "" "%~dp0tarnish-gui.exe" %2
exit /b 0

:cli
set "PATH=%~dp0;%PATH%"
echo.
echo   Tarnish command line. Try:
echo     tarnish info      ^<file^>
echo     tarnish funcs     ^<file^> -f text
echo     tarnish decompile ^<file^> ^<function^>
echo     tarnish traits    ^<file^>
echo     tarnish --help
echo.
cmd /k
