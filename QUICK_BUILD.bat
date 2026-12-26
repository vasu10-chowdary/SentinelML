@echo off
REM SentinelML V2 - Quick Build Script
REM ==================================

echo.
echo ========================================
echo  SentinelML V2 - Quick Build
echo ========================================
echo.

echo [1/4] Creating clean virtual environment...
python -m venv build_env
if errorlevel 1 (
    echo ERROR: Failed to create venv
    pause
    exit /b 1
)

echo [2/4] Activating virtual environment...
call build_env\Scripts\activate.bat
if errorlevel 1 (
    echo ERROR: Failed to activate venv
    pause
    exit /b 1
)

echo [3/4] Installing dependencies (only 7 packages)...
pip install -r requirements.txt
if errorlevel 1 (
    echo ERROR: Failed to install dependencies
    pause
    exit /b 1
)

echo [4/4] Building EXE with PyInstaller...
echo This will take 2-3 minutes...
python -m PyInstaller SentinelML.spec --clean --noconfirm
if errorlevel 1 (
    echo ERROR: PyInstaller build failed
    pause
    exit /b 1
)

echo.
echo ========================================
echo  BUILD COMPLETE!
echo ========================================
echo.
echo EXE location: dist\SentinelML\SentinelML.exe
echo.
echo To test, run: dist\SentinelML\SentinelML.exe
echo.
pause
