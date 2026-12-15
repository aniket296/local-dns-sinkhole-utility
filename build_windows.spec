# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for Local DNS Sinkhole & Ad Blocker Utility (standalone Windows .exe)."""

from pathlib import Path

block_cipher = None
project_root = Path.cwd()

a = Analysis(
    ["src/main.py"],
    pathex=[str(project_root)],
    binaries=[],
    datas=[
        ("assets/app_icon.ico", "assets"),
    ],
    hiddenimports=[
        "PIL",
        "PIL.Image",
        "PIL.ImageDraw",
        "dotenv",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="LocalDnsSinkhole",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="assets/app_icon.ico",
)
