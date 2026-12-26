@echo off
REM ===========================================================
REM SentinelML V2 — Developer Build Script
REM ===========================================================
REM Builds the DEVELOPER VERSION (with console for debugging)
REM ===========================================================

echo.
echo ===========================================================
echo SENTINELML V2 — DEVELOPER BUILD
echo ===========================================================
echo.

REM Check if build environment exists
if not exist "build_env\Scripts\activate.bat" (
    echo ERROR: build_env not found!
    echo Please create virtual environment first.
    pause
    exit /b 1
)

REM Activate build environment
echo [1/4] Activating build environment...
call build_env\Scripts\activate.bat

REM Clean previous builds
echo.
echo [2/4] Cleaning previous builds...
if exist "dist\SentinelML_Dev" rmdir /S /Q "dist\SentinelML_Dev"
if exist "build" rmdir /S /Q "build"

REM Build developer executable
echo.
echo [3/4] Building developer executable...
echo        This may take 2-5 minutes...
echo.
pyinstaller --clean --noconfirm SentinelML_Developer.spec

REM Check if build succeeded
echo.
echo [4/4] Checking build result...
if exist "dist\SentinelML_Dev\SentinelML_Dev.exe" (
    echo.
    echo ===========================================================
    echo ✅ BUILD SUCCESSFUL!
    echo ===========================================================
    echo.
    echo Developer executable: dist\SentinelML_Dev\SentinelML_Dev.exe
    echo.
    echo FEATURES:
    echo - Console window for debugging
    echo - Detailed error messages
    echo - Log output visible
    echo.
    echo Test it now:
    echo   dist\SentinelML_Dev\SentinelML_Dev.exe
    echo.
) else (
    echo.
    echo ===========================================================
    echo ❌ BUILD FAILED!
    echo ===========================================================
    echo.
)

echo ===========================================================
pause
