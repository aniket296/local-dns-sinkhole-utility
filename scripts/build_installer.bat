@echo off
setlocal
cd /d "%~dp0\.."

echo [Step 1] Building standalone Windows executable...
call "scripts\build_exe.bat"
if errorlevel 1 (
    echo [Error] Standalone executable build failed. Aborting installer build.
    exit /b 1
)

echo [Step 2] Locating Inno Setup 6 compiler ^(ISCC.exe^)...
set "ISCC_PATH="

if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC_PATH=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC_PATH if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC_PATH=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not defined ISCC_PATH if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC_PATH=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"

if not defined ISCC_PATH (
    for /f "delims=" %%I in ('where ISCC.exe 2^>nul') do (
        if not defined ISCC_PATH set "ISCC_PATH=%%I"
    )
)

if not defined ISCC_PATH goto :no_inno

echo [Step 3] Compiling Windows installer via "%ISCC_PATH%"...
"%ISCC_PATH%" "installer\setup.iss"
if errorlevel 1 (
    echo [Error] Inno Setup compilation failed.
    exit /b 1
)

echo [Success] Built Windows installer: %CD%\dist_installer\LocalDnsSinkhole_Setup.exe
exit /b 0

:no_inno
echo.
echo [Notice] Inno Setup 6 ^(ISCC.exe^) was not found on this machine.
echo [Ready]  Your standalone executable is ready at: %CD%\dist\LocalDnsSinkhole.exe
echo [Hint]   To compile the Windows installer, install Inno Setup 6 from:
echo          https://jrsoftware.org/isdl.php
exit /b 0
