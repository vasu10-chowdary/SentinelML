@echo off
REM ===========================================================
REM SentinelML V2 — Production Build Script
REM ===========================================================
REM Builds the FINAL USER VERSION (no console window)
REM ===========================================================

echo.
echo ===========================================================
echo SENTINELML V2 — PRODUCTION BUILD
echo ===========================================================
echo.

REM Check if build environment exists
if not exist "build_env\Scripts\activate.bat" (
    echo ERROR: build_env not found!
    echo Please create virtual environment first:
    echo   python -m venv build_env
    echo   build_env\Scripts\activate.bat
    echo   pip install -r requirements.txt
    pause
    exit /b 1
)

REM Activate build environment
echo [1/4] Activating build environment...
call build_env\Scripts\activate.bat

REM Clean previous builds
echo.
echo [2/4] Cleaning previous builds...
if exist "dist\SentinelML.exe" del /Q "dist\SentinelML.exe"
if exist "build" rmdir /S /Q "build"

REM Build production executable
echo.
echo [3/4] Building production executable...
echo        This may take 2-5 minutes...
echo.
pyinstaller --clean --noconfirm SentinelML_Production.spec

REM Check if build succeeded
echo.
echo [4/4] Checking build result...
if exist "dist\SentinelML.exe" (
    echo.
    echo ===========================================================
    echo ✅ BUILD SUCCESSFUL!
    echo ===========================================================
    echo.
    echo Production executable: dist\SentinelML.exe
    echo.
    echo Size:
    dir "dist\SentinelML.exe" | find "SentinelML.exe"
    echo.
    echo IMPORTANT:
    echo - NO console window will appear
    echo - Double-click to launch
    echo - Suitable for distribution
    echo.
    echo Test it now:
    echo   dist\SentinelML.exe
    echo.
) else (
    echo.
    echo ===========================================================
    echo ❌ BUILD FAILED!
    echo ===========================================================
    echo.
    echo Check the output above for errors.
    echo.
)

echo ===========================================================
pause
