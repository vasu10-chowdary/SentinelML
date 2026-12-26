# -*- mode: python ; coding: utf-8 -*-
"""
SentinelML V2 — Developer Build Specification
===============================================
WITH CONSOLE WINDOW for debugging and development
"""

import os
from pathlib import Path

# Get project root
project_root = Path(SPECPATH)

a = Analysis(
    ['app.py'],
    pathex=[],
    binaries=[],
    datas=[
        # Models (ML engine)
        ('models', 'models'),
        
        # Constants and config
        ('constants.py', '.'),
        ('config.py', '.'),
        
        # Demo data
        ('demo_data.py', '.'),
        
        # Include all documentation for developers
        ('*.md', 'docs'),
    ],
    hiddenimports=[
        # Scikit-learn
        'sklearn.ensemble._forest',
        'sklearn.tree._tree',
        'sklearn.utils._typedefs',
        'sklearn.utils._heap',
        'sklearn.utils._sorting',
        'sklearn.utils._vector_sentinel',
        'sklearn.neighbors._partition_nodes',
        
        # Core ML dependencies
        'sklearn.ensemble',
        'sklearn.tree',
        'sklearn.preprocessing',
        
        # Other dependencies
        'customtkinter',
        'psutil',
        'numpy',
        'joblib',
        'PIL',
        'PIL._tkinter_finder',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,  # No optimization for debugging
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SentinelML_Dev',
    debug=True,  # Enable debug mode
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,  # No compression for faster builds
    console=True,  # CONSOLE for developers
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='SentinelML_Dev',
)
