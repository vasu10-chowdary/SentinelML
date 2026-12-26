# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['diag_test.py'],
    pathex=['.'],
    binaries=[],
    datas=[],
    hiddenimports=['ai', 'ai.provider', 'ai.sentinel_ai', 'gui.pages.sentinel_ai_page', 'requests', 'urllib3', 'certifi', 'charset_normalizer', 'idna', 'typing_extensions'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='SentinelML_Diag',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
