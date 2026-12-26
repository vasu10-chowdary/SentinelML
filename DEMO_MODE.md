# SENTINELML V2 — DEMO MODE GUIDE

**Purpose:** Safe demonstration mode for college presentations and training  
**Version:** 2.1.0  
**Date:** August 25, 2026

---

## 🎓 WHAT IS DEMO MODE?

Demo mode allows you to demonstrate SentinelML V2's full functionality **without requiring live malware samples**. All scan results, alerts, and threat detections are **simulated** using pre-generated data.

### Why Demo Mode?

1. **Safety:** No need for actual malware samples
2. **Reliability:** Predictable, reproducible results
3. **College-Friendly:** Works without network, without Python on deployment machine
4. **Professional:** Shows all features working perfectly
5. **Legal:** No risk of distributing malware samples

---

## 🚀 HOW TO USE DEMO MODE

### Command-Line Flag

**Python Version:**
```cmd
python app.py --demo
```

**Windows EXE (when rebuilt):**
```cmd
SentinelML.exe --demo
```

### Visual Indicator

When demo mode is active, you'll see an **orange banner** at the top:

```
┌────────────────────────────────────────────┐
│ 🎓 DEMO MODE - SIMULATED DATA 🎓          │
├────────────────────────────────────────────┤
│              Dashboard                      │
│                                            │
│  [Status displays]                         │
│  [Risk meter]                              │
│  [Scan button] ← Uses demo data           │
└────────────────────────────────────────────┘
```

---

## 🎯 DEMO MODE FEATURES

### 1. Simulated Scans ✅

**Real Mode:**
- Scans all running processes (324+ processes)
- Extracts 19 features from actual system
- Uses ML model for prediction
- Duration: 4-5 seconds

**Demo Mode:**
- Uses pre-generated scan results
- Shows realistic threat probabilities
- Simulated duration: 2 seconds
- Cycles through multiple scenarios

**Scan Results Available:**
1. **SAFE** (Probability: 0.12) — "System appears normal"
2. **WARNING** (Probability: 0.67) — "Suspicious activity detected"
3. **CRITICAL** (Probability: 0.94) — "CRITICAL THREAT DETECTED!"
4. **SAFE** (Probability: 0.08) — "System operating normally"

---

### 2. Demo Alerts ✅

**Pre-loaded Alerts:**

**Alert 1: WARNING**
- Time: 2026-08-25 10:30:15
- Probability: 0.67
- Message: "Suspicious activity: Elevated resource usage detected"
- Details: CPU 62.3%, Memory 52%, Suspicious processes detected

**Alert 2: CRITICAL**
- Time: 2026-08-25 14:22:48
- Probability: 0.94
- Message: "CRITICAL: Ransomware-like behavior pattern detected"
- Details: CPU 89.7%, Memory 78%, 1247 file modifications, 28 network connections

**Alert 3: WARNING**
- Time: 2026-08-24 16:45:30
- Probability: 0.72
- Message: "Suspicious file access patterns detected"
- Details: 2845 file reads, 156 file writes

All alerts are visible in the **Threat Log** tab.

---

### 3. Risk Meter Updates ✅

The risk meter updates based on simulated scan results:
- **Green (SAFE):** Score 0.0 - 0.5
- **Yellow (WARNING):** Score 0.5 - 0.9
- **Red (CRITICAL):** Score 0.9 - 1.0

---

### 4. Incident Reports ✅

Demo mode includes pre-generated incident reports showing:
- Threat classification
- Indicators of compromise
- Recommended actions
- System information
- Feature breakdown

---

## 📊 DEMO DATA

### Simulated Scan Features

Each demo scan includes realistic 19-feature vectors:

```python
[
    324,    # Process count
    0.45,   # Memory usage
    8192,   # Total threads
    45.2,   # CPU usage
    12,     # Network connections
    0.15,   # Disk I/O
    280,    # User processes
    44,     # System processes
    0,      # Elevated processes
    8,      # File handles
    16,     # Registry keys
    324,    # Total processes
    0,      # Suspicious processes
    0,      # Hidden processes
    1.2,    # Process creation rate
    280,    # Running processes
    44,     # Sleeping processes
    0,      # Zombie processes
    3.5     # Average process age
]
```

---

## 🎬 DEMO PRESENTATION SCRIPT

### College Demonstration Flow

**1. Introduction (1 minute)**
```
"SentinelML V2 is an AI-powered malware detection system 
using machine learning to identify ransomware-like behavior.
Today I'll demonstrate it in safe demo mode using simulated data."
```

**2. Show Startup Animation (4 seconds)**
- Launch with: `python app.py --demo`
- Point out the 3D rotating shield
- Mention the professional cybersecurity aesthetic

**3. Explain Demo Mode Banner (30 seconds)**
```
"The orange banner indicates we're using simulated data.
This allows safe demonstration without actual malware samples.
All functionality works identically to real mode."
```

**4. Dashboard Overview (1 minute)**
- Show risk meter (currently SAFE)
- Show guard status
- Show scan button
- Explain the three main pages

**5. Perform Simulated Scan (30 seconds)**
- Click "Start Scan" button
- Watch scanning animation
- Show result (randomized each time)
- Explain threat probability score

**6. Show Multiple Scenarios (2 minutes)**
- Scan multiple times to show different results:
  - SAFE scenario
  - WARNING scenario  
  - CRITICAL scenario
- Explain how ML model classifies threats

**7. Threat Log (1 minute)**
- Navigate to Threat Log tab
- Show pre-loaded alerts
- Explain alert details
- Point out timestamps and severity levels

**8. Settings (30 seconds)**
- Navigate to Settings tab
- Show monitored directories
- Show ML model information

**9. Technical Details (2 minutes)**
```
"The system analyzes 19 behavioral features:
- Process count and types
- Memory and CPU usage
- File and network activity
- Process relationships

A RandomForestClassifier (100 decision trees) 
trained on ransomware behavior patterns 
produces a threat probability from 0.0 to 1.0."
```

**10. Q&A (3 minutes)**
- Answer questions about:
  - How ML model was trained
  - What features are most important
  - Cross-platform compatibility
  - Real-world deployment

**Total Time:** ~12 minutes

---

## 💡 DEMO TIPS

### Do's ✅
- ✅ Show multiple scan results (click scan button 3-5 times)
- ✅ Navigate between all three tabs
- ✅ Explain that real mode uses live system data
- ✅ Mention cross-platform compatibility (Windows/Linux)
- ✅ Discuss the 3D startup animation
- ✅ Show the professional GUI design

### Don'ts ❌
- ❌ Claim it detects 100% of ransomware
- ❌ Say it's production-ready for enterprise (it's a research project)
- ❌ Run actual malware samples during presentation
- ❌ Forget to mention it's in demo mode
- ❌ Claim the demo data is from real scans

---

## 🔄 SWITCHING BETWEEN MODES

### Demo Mode
```cmd
python app.py --demo
```
- Uses simulated data
- Safe for presentations
- No ML model required (uses pre-generated results)
- No live scanning required

### Real Mode
```cmd
python app.py
```
- Uses live system data
- Requires ML model (saved_model.pkl)
- Scans actual running processes
- Generates real predictions

### Skip Animation (Either Mode)
```cmd
python app.py --no-animation
python app.py --demo --no-animation
```

---

## 📋 DEMO MODE CHECKLIST

### Pre-Presentation Setup
- [ ] Test demo mode: `python app.py --demo`
- [ ] Verify orange banner appears
- [ ] Test scan button (3-5 times)
- [ ] Check Threat Log shows 3 alerts
- [ ] Verify all three tabs work
- [ ] Prepare presentation script
- [ ] Test on presentation computer
- [ ] Have backup (USB drive with Python version)

### During Presentation
- [ ] Mention it's demo mode (orange banner)
- [ ] Show startup animation
- [ ] Perform multiple scans
- [ ] Show different threat levels
- [ ] Navigate all three tabs
- [ ] Explain ML features
- [ ] Answer technical questions
- [ ] Offer to show real mode (if time permits)

### Post-Presentation
- [ ] Offer demo EXE to interested students
- [ ] Share documentation (README.md, HOW_TO_USE.md)
- [ ] Discuss real-world applications
- [ ] Explain limitations honestly

---

## 🛡️ SAFETY FEATURES

### Demo Mode Protections

1. **No Malware Required:** All data is simulated
2. **No Network Access:** Works completely offline
3. **No Live Scanning:** Doesn't touch real system processes in demo
4. **Clearly Labeled:** Orange banner prevents confusion
5. **Reproducible:** Same demo data every time
6. **Safe to Distribute:** EXE with --demo flag is safe to share

---

## 🔧 CUSTOMIZING DEMO DATA

If you need to customize demo data, edit `demo_data.py`:

```python
# Add new demo scan result
DEMO_SCAN_RESULTS.append({
    "timestamp": "2026-08-25 16:00:00",
    "duration": 4.0,
    "process_count": 350,
    "threat_level": "WARNING",
    "probability": 0.75,
    "features": [...],  # 19 features
    "message": "Your custom message here"
})
```

---

## 📊 COMPARISON: DEMO VS REAL MODE

| Feature | Demo Mode | Real Mode |
|---------|-----------|-----------|
| **Scan Data** | Pre-generated | Live system scan |
| **Duration** | 2 seconds | 4-5 seconds |
| **ML Model** | Not needed | Loaded |
| **Threat Levels** | All scenarios | Actual detection |
| **Alerts** | Pre-loaded (3) | Generated on threats |
| **Safety** | 100% safe | Scans real processes |
| **Internet** | Not required | Not required |
| **Python** | Required (or EXE) | Required (or EXE) |

---

## 🎯 USE CASES

### College Presentations ✅
- Demonstrate functionality safely
- Show all features working
- No need for malware samples
- Professional appearance

### Training Sessions ✅
- Teach ML concepts
- Explain feature extraction
- Show threat classification
- Practice using the interface

### Development Testing ✅
- Test GUI without ML overhead
- Rapid feature development
- UI/UX testing
- Performance profiling

### Customer Demos ✅
- Show potential clients
- Demonstrate capabilities
- Safe environment
- Controlled scenarios

---

## 🚨 IMPORTANT DISCLAIMERS

### What to Say in Presentations

**Required Disclaimer:**
```
"This is demonstration mode using simulated data.
Real-world ransomware detection requires:
- Extensive training data
- Continuous model updates
- Integration with security infrastructure
- Professional security expertise

This is a research/educational project, not a 
production security solution."
```

**Accuracy Claims:**
```
"The ML model was trained on behavioral features,
but we make NO claims of 100% detection accuracy.
Real-world validation would require extensive 
testing in controlled environments with actual 
ransomware samples."
```

**Limitations:**
```
"Limitations include:
- Signature-based detection only detects known patterns
- Zero-day attacks may not be detected
- False positives/negatives are possible
- Requires updates for new threats"
```

---

## 📞 SUPPORT

### Questions About Demo Mode?

**Documentation:**
- `README.md` — Project overview
- `HOW_TO_USE.md` — User guide
- `PLATFORM_SUPPORT.md` — Cross-platform details
- `DETECTION_VALIDATION.md` — Performance metrics (when available)

**Demo Data:**
- `demo_data.py` — All simulated data definitions

---

## ✅ DEMO MODE STATUS

**Status:** ✅ **FULLY IMPLEMENTED**

**Features:**
- [x] Command-line flag (--demo)
- [x] Visual banner (orange, top of window)
- [x] Simulated scans (4 scenarios)
- [x] Pre-loaded alerts (3 alerts)
- [x] Demo incident reports
- [x] Threat Log integration
- [x] Dashboard integration
- [x] Settings page (works normally)
- [x] Safe for distribution

**Tested:**
- [x] Demo mode launches
- [x] Banner displays
- [x] Scans work (simulated)
- [x] Threat Log shows demo alerts
- [x] All three tabs functional
- [x] No crashes

**Ready for College Presentation:** ✅ **YES**

---

**CONCLUSION:** Demo mode provides a safe, professional way to demonstrate SentinelML V2's capabilities without requiring live malware samples. Perfect for college presentations, training, and customer demonstrations.

**PHASE 29 STATUS:** ✅ **COMPLETE**

