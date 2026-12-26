@echo off
setlocal enabledelayedexpansion

echo ============================================================
echo SentinelML V2 - Release Build Script (Isolated Virtualenv)
echo ============================================================

cd /d "%~dp0"

set "BUILD_VENV=.venv-build"

if not exist "%BUILD_VENV%\Scripts\python.exe" (
    echo [1/5] Creating clean build virtual environment: %BUILD_VENV%...
    python -m venv "%BUILD_VENV%"
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment!
        exit /b 1
    )
) else (
    echo [1/5] Using build virtual environment: %BUILD_VENV%
)

echo [2/5] Installing pinned dependencies into build venv...
"%BUILD_VENV%\Scripts\python.exe" -m pip install --quiet --upgrade pip
"%BUILD_VENV%\Scripts\python.exe" -m pip install --quiet -r requirements.txt -r requirements-build.txt
if errorlevel 1 (
    echo [ERROR] Failed to install dependencies!
    exit /b 1
)

echo [Build Venv Package Count]
"%BUILD_VENV%\Scripts\python.exe" -m pip list

echo [3/5] Cleaning previous build artifacts...
if exist "build" rd /s /q "build"
if exist "dist\SentinelML" rd /s /q "dist\SentinelML" 2>nul

echo [4/5] Freezing application with PyInstaller...
"%BUILD_VENV%\Scripts\python.exe" -m PyInstaller -y SentinelML.spec --clean
if errorlevel 1 (
    echo [ERROR] PyInstaller build failed!
    exit /b 1
)

echo [5/5] Verifying output executable...
if not exist "dist\SentinelML\SentinelML.exe" (
    echo [ERROR] SentinelML.exe was not created in dist\SentinelML!
    exit /b 1
)

echo ============================================================
echo [SUCCESS] Clean build completed: dist\SentinelML\SentinelML.exe
echo ============================================================
exit /b 0
