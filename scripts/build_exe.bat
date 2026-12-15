@echo off
setlocal
cd /d "%~dp0\.."

if not exist ".venv\Scripts\python.exe" (
    echo [Error] .venv not found. Create it and install dependencies first.
    exit /b 1
)

call ".venv\Scripts\activate.bat"

echo [1/3] Running automated pytest unit test suite...
pytest
if errorlevel 1 (
    echo [Error] Unit tests failed. Aborting build.
    exit /b 1
)

echo [2/3] Generating multi-resolution Windows icon...
python scripts\generate_icon.py
if errorlevel 1 (
    echo [Error] Icon generation failed.
    exit /b 1
)

echo [3/3] Compiling standalone Windows executable via PyInstaller...
pyinstaller --clean --noconfirm build_windows.spec
if errorlevel 1 (
    echo [Error] PyInstaller build failed.
    exit /b 1
)

if not exist "dist\LocalDnsSinkhole.exe" (
    echo [Error] Expected output dist\LocalDnsSinkhole.exe was not created.
    exit /b 1
)

echo [Success] Built standalone executable: %CD%\dist\LocalDnsSinkhole.exe
exit /b 0
