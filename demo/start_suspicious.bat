@echo off
setlocal
cd /d "%~dp0"
echo Starting SentinelML External Simulator (Suspicious Scenario)...
where python >nul 2>&1
if %errorlevel%==0 (
    python "%~dp0fake_ransomware.py" --scenario suspicious
    goto :done
)
where py >nul 2>&1
if %errorlevel%==0 (
    py -3 "%~dp0fake_ransomware.py" --scenario suspicious
    goto :done
)
echo [ERROR] Python 3.x is required to run fake_ransomware.py.
pause
exit /b 1
:done
endlocal
