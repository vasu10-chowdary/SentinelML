@echo off
setlocal
cd /d "%~dp0"
echo Stopping SentinelML External Simulator and clearing synthetic telemetry...
powershell -NoProfile -Command "$p = Join-Path $env:LOCALAPPDATA 'SentinelML\external_telemetry.json'; if (Test-Path $p) { try { $d = Get-Content $p -Raw | ConvertFrom-Json; if ($d.pid) { $proc = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$d.pid) -ErrorAction SilentlyContinue; if ($proc -and $proc.CommandLine -like '*fake_ransomware.py*') { Stop-Process -Id ([int]$d.pid) -Force -ErrorAction SilentlyContinue } } } catch {} }"
where python >nul 2>&1
if %errorlevel%==0 (
    python "%~dp0fake_ransomware.py" --stop
    goto :done
)
where py >nul 2>&1
if %errorlevel%==0 (
    py -3 "%~dp0fake_ransomware.py" --stop
    goto :done
)
powershell -NoProfile -Command "$p = Join-Path $env:LOCALAPPDATA 'SentinelML\external_telemetry.json'; if (Test-Path $p) { Remove-Item $p -Force; Write-Host ('External telemetry cleared: ' + $p) } else { Write-Host 'No active external telemetry found.' }"
:done
endlocal
