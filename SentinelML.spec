# -*- mode: python ; coding: utf-8 -*-
# SentinelML V2 - PyInstaller Spec File
# Target: Windows Desktop Application (one-dir mode, windowed, non-admin)

from PyInstaller.utils.hooks import collect_data_files

block_cipher = None

# ── Data files ─────────────────────────────────────────────────────────────────
# Bundle ONLY models, metrics, icon, and customtkinter theme assets.
# Explicitly DO NOT bundle any config files, logs, or alert JSONs.
datas = [
    ('models/saved_model.pkl', 'models'),
    ('models/scaler.pkl', 'models'),
    ('models/metrics.json', 'models'),
    ('models/empirical/malmem_model.pkl', 'models/empirical'),
    ('models/empirical/malmem_scaler.pkl', 'models/empirical'),
    ('models/empirical/malmem_metadata.json', 'models/empirical'),
    ('demo_samples/malmem_benign_heldout.csv', 'demo_samples'),
    ('demo_samples/malmem_malware_heldout.csv', 'demo_samples'),
    ('demo_samples/malmem_mixed_heldout.csv', 'demo_samples'),
    ('sentinel_icon.ico', '.'),
]
datas += collect_data_files('customtkinter')

# ── Hidden imports with explanations ───────────────────────────────────────────
hiddenimports = [
    # Deserialized dynamically via joblib from saved_model.pkl; not statically visible
    'sklearn.ensemble._forest',
    # GradientBoostingClassifier deserialized dynamically from models/empirical/malmem_model.pkl
    'sklearn.ensemble._gb',
    # LogisticRegression and linear estimators used in empirical classification support
    'sklearn.linear_model',
    'sklearn.linear_model._logistic',
    # Tree node & split routines required by pickled RandomForest and GBDT estimators
    'sklearn.tree',
    # StandardScaler class and transform routines loaded dynamically from scaler.pkl
    'sklearn.preprocessing._data',
    # Shared sklearn unpickling serialization lock across threads
    'ml.loader_lock',
    # Empirical CIC-MalMem-2022 classifier loaded lazily from EmpiricalMLPage
    'ml.empirical_predictor',
    # Empirical ML UI page imported lazily inside MainWindow._build_pages
    'gui.pages.empirical_ml',
    # Scipy math / special functions used by scikit-learn Cython extensions
    'scipy.special',
    # Scipy dynamic transform tables frequently missed during AST analysis
    'scipy.spatial.transform._rotation_groups',
    # Serialization / deserialization backend used dynamically in predictor
    'joblib',
    # C-extension Windows process and handle inspection library
    'psutil',
    # Modern CustomTkinter widget framework loaded at runtime
    'customtkinter',
    # Pillow Tkinter interface finder required in frozen windowed applications
    'PIL._tkinter_finder',
    # File monitoring backend utilizing dynamic OS-specific event dispatchers
    'watchdog',
]

a = Analysis(
    ['app.py'],
    pathex=['.'],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'tkinter.test',
        'pytest',
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(
    a.pure,
    a.zipped_data,
    cipher=block_cipher,
)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SentinelML',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='sentinel_icon.ico',
    uac_admin=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='SentinelML',
)
