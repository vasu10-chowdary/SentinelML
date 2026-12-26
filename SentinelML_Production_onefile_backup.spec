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
        ('sentinel_icon.ico', '.'),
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
        # AI / SentinelAI
        'ai', 'ai.provider', 'ai.sentinel_ai', 'ai.__init__',
        # HTTP / network (SentinelAI needs these)
        'requests', 'urllib3', 'certifi', 'charset_normalizer', 'idna',
        # Scikit-learn hidden imports required by RandomForest
        'sklearn.ensemble._forest',
        'sklearn.tree._tree',
        'sklearn.metrics._pairwise_distances_reduction._datasets_pair',
        'sklearn.metrics._pairwise_distances_reduction._middle_term_computer',
        'sklearn.utils._chunking',
        'sklearn.utils._param_validation',
        'sklearn.utils._typedefs',
        'sklearn.utils._heap',
        'sklearn.utils._sorting',
        'sklearn.utils._vector_sentinel',
        'sklearn.neighbors._partition_nodes',
        # Core ML
        'sklearn.ensemble',
        'sklearn.tree',
        'sklearn.preprocessing',
        # GUI — main window & shared
        'gui.main_window',
        'gui.startup_animation',
        'gui.dashboard_3d',
        # GUI — all pages (lazy-loaded at runtime, must be explicitly listed)
        'gui.pages.dashboard',
        'gui.pages.threats',
        'gui.pages.settings',
        'gui.pages.sentinel_ai_page',
        'gui.pages.ransomware',
        'gui.pages.scan_visualizer',
        # Other runtime dependencies
        'customtkinter',
        'psutil',
        'numpy',
        'joblib',
        'PIL',
        'PIL._tkinter_finder',
        'webbrowser',
        'win32gui', 'win32api', 'win32con',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # Exclude unnecessary packages
        'matplotlib',
        'pandas',
        # 'scipy',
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
    console=False,  # NO CONSOLE for production
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='sentinel_icon.ico',  # Set application icon
    version_file=None,  # TODO: Add version info when available
)




