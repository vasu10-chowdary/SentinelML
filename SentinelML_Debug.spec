# -*- mode: python ; coding: utf-8 -*-
"""
SentinelML V2 â€” Production Build Specification
================================================
NO CONSOLE WINDOW for end users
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
        
        # Demo data (for demo mode)
        ('demo_data.py', '.'),
        
        # Documentation (optional, for Help menu)
        # ('HOW_TO_USE.md', 'docs'),
        # ('DEMO_MODE.md', 'docs'),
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
        
        # GUI modules (dynamically imported)
        'gui.startup_animation',
        'gui.pages.dashboard',
        'gui.pages.threats',
        'gui.pages.settings',
        'gui.pages.architecture',
        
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
    excludes=[
        # Exclude unnecessary packages
        'matplotlib',
        'pandas',
        'scipy',
        'pytest',
        'IPython',
        'jupyter',
    ],
    noarchive=False,
    optimize=2,  # Optimize bytecode
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='SentinelML',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,  # NO CONSOLE for production
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,  # TODO: Add icon file when available
    version_file=None,  # TODO: Add version info when available
)


