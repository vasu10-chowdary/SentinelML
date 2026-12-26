================================================================================
SentinelML V2 — External Ransomware Telemetry Simulator Package
================================================================================

PURPOSE
-------
This standalone package generates completely harmless, synthetic 19-feature
telemetry JSON heartbeats for academic demonstration of SentinelML V2.

SAFETY GUARANTEES
-----------------
- NO files are encrypted, modified, renamed, or deleted.
- NO registry keys, Windows Defender settings, or shadow copies are touched.
- NO persistence, network propagation, or malicious payloads exist.
- Synthetic telemetry is evaluated by SentinelML ONLY when SentinelML is
  explicitly launched in Demo Mode (--demo).
- Normal Mode ("SentinelML.exe" without --demo) strictly rejects synthetic
  telemetry and always scans live host state.
- All simulated alerts are isolated to %LOCALAPPDATA%\SentinelML\alerts_demo.json
  and never touch real alerts.json.

REQUIREMENTS
------------
- Python 3.x installed and available on PATH (python or py -3).
- SentinelML V2 running in Demo Mode:
    SentinelML.exe --demo
  (or launch "SentinelML (Demo Mode)" from the Windows Start Menu)

INCLUDED FILES
--------------
- fake_ransomware.py     : Safe synthetic 19-feature telemetry generator
- start_benign.bat       : Starts Benign System simulation (~1% SAFE)
- start_suspicious.bat   : Starts Suspicious Behaviour simulation (~67% WARNING)
- start_ransomware.bat   : Starts Ransomware-Like simulation (~91% CRITICAL)
- stop_simulation.bat    : Stops running simulator & clears external telemetry
- README.txt             : This documentation file

USAGE STEPS (COLLEGE DEMONSTRATION)
-----------------------------------
1. Launch SentinelML in Demo Mode:
      SentinelML.exe --demo
2. Double-click start_benign.bat (keep the console window open) and run
   "Fast Live Scan" in SentinelML -> evaluates Benign synthetic telemetry.
3. Run stop_simulation.bat (or press Ctrl+C in the simulator console).
4. Double-click start_suspicious.bat (optional) or start_ransomware.bat and run
   "Fast Live Scan" -> evaluates Suspicious / Ransomware synthetic telemetry.
5. Run stop_simulation.bat to stop the simulator and clear external telemetry.
6. Run Normal Mode ("SentinelML.exe" without --demo) to verify live host scan
   and that synthetic telemetry is rejected outside Demo Mode.
================================================================================
