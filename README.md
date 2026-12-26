# SentinelML V2 + SentinelAI

## What This Application Does

SentinelML V2 detects ransomware and suspicious process behavior using Machine Learning.
SentinelAI is a Security Copilot that explains ML results — it cannot override them.

**RANDOM FOREST = DETECT | SENTINELAI = EXPLAIN | USER = DECIDES**

---

## How to Enable SentinelAI

### Option 1: Gemini (Free Cloud API)
1. Get a free key from https://aistudio.google.com/app/apikey
2. Open SentinelML -> Settings -> SentinelAI Copilot -> Paste key
3. Click TEST AI

### Option 2: Ollama (Local, Private)
1. Install Ollama from https://ollama.com
2. Run: ollama pull llama3
3. Open SentinelML -> Settings -> Backend: ollama -> Click TEST AI

Without AI configured, SentinelML scans and detects normally. AI is optional.

---

## Running

```
python app.py                      # Source: Normal mode
python app.py --demo               # Source: Demo mode
python app.py --selftest           # Source: Headless self-test

dist\SentinelML\SentinelML.exe          # Frozen: Normal mode
dist\SentinelML\SentinelML.exe --demo   # Frozen: Demo mode
dist\SentinelML\SentinelML.exe --selftest # Frozen: Headless self-test
```

---

## Build & Install

### 1. Requirements
Install the exact pinned dependencies:
```cmd
pip install -r requirements.txt
```

### 2. Build Frozen Executable
Run the automated build script:
```cmd
build.bat
```
This produces `dist\SentinelML\SentinelML.exe` in one-dir mode with all models and theme assets bundled.

### 3. Build Windows Installer (Inno Setup)
To build the setup executable (`dist\SentinelML_Setup.exe`):
1. Install [Inno Setup 6](https://jrsoftware.org/isdl.php)
2. Compile the installer script:
```cmd
iscc installer\SentinelML.iss
```
This creates `dist\SentinelML_Setup.exe` supporting:
- 64-bit Windows installation to `{autopf}\SentinelML` (standard user or admin)
- Desktop and Start Menu shortcuts (Normal and Demo mode)
- Clean uninstallation with an option to preserve or delete `%LOCALAPPDATA%\SentinelML` user data

### 4. Portable Package
A standalone portable zip is available at:
```
dist\SentinelML_portable.zip
```
Simply unzip and run `SentinelML\SentinelML.exe` without installation.

---

## Architecture

```
GUI -> Scan Engine -> 19 Features -> Standard Scaler -> Random Forest -> SAFE/WARNING/THREAT
                                                                              |
                                                                         SentinelAI (explains only)
```

---

## AI Safety Rules

- AI never overrides ScanState
- AI never invents files, malware names, or probabilities
- File contents are NEVER sent to AI providers
- Only numerical scan metadata is provided to AI

---

## Cybercrime Reporting (India)
Portal: https://cybercrime.gov.in/
Helpline: 1930
