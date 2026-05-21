# -*- mode: python ; coding: utf-8 -*-
# LAN Clipboard — PyInstaller 打包配置
# 构建命令:
#   pyinstaller lan_clipboard.spec

import os
import sys
from pathlib import Path

_PROJECT_DIR = Path(SPECPATH)  # spec 文件所在目录 = lan_clipboard/

a = Analysis(
    # === 入口脚本 ===
    [str(_PROJECT_DIR / 'app.py')],

    pathex=[str(_PROJECT_DIR)],

    # === 二进制文件收集 ===
    binaries=[
        # _rust.pyd — cryptography 的核心 OpenSSL Rust 绑定
        # PyInstaller 的自动收集可能漏掉此文件
        (
            str(list(Path(sys.prefix).rglob('site-packages/cryptography/hazmat/bindings/_rust.pyd'))[0]),
            'cryptography/hazmat/bindings',
        ),
    ],

    # === 隐藏导入（所有隐式 import 在此声明） ===
    hiddenimports=[
        # tkinter
        'tkinter',
        'tkinter.ttk',
        'tkinter.messagebox',
        'tkinter.filedialog',
        '_tkinter',

        # cryptography — 完整模块树
        'cryptography',
        'cryptography.hazmat',
        'cryptography.hazmat.primitives',
        'cryptography.hazmat.primitives.ciphers',
        'cryptography.hazmat.primitives.ciphers.aead',
        'cryptography.hazmat.primitives.hashes',
        'cryptography.hazmat.primitives.kdf',
        'cryptography.hazmat.backends',
        'cryptography.hazmat.backends.openssl',
        'cryptography.hazmat.bindings',
        'cryptography.hazmat.bindings._rust',
        'cryptography.hazmat.bindings.openssl',

        # LAN Clipboard 模块
        'protocol',
        'discovery',
        'transport',
        'clipboard_utils',

        # 标准库
        'json',
        'uuid',
        'socket',
        'struct',
        'zlib',
        'hashlib',
        'threading',
        'ctypes',
        'traceback',
        'pathlib',
        'queue',
        'dataclasses',
    ],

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
    # === 输出配置 ===
    name='LAN-Clipboard',
    icon=None,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,          # 不显示控制台窗口（GUI应用）
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
