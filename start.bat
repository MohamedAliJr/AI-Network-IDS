@echo off
setlocal
pushd "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo ERROR: Run setup.ps1 first.
    pause
    popd
    exit /b 1
)

".venv\Scripts\python.exe" -u main.py %*
set "RESULT=%ERRORLEVEL%"

if not "%RESULT%"=="0" (
    echo.
    echo Application exited with code %RESULT%.
    pause
)

popd
exit /b %RESULT%
