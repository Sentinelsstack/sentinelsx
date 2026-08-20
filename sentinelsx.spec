# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for the SentinelsX standalone CLI.
#
# Build with:
#   pyinstaller sentinelsx.spec
# Output: dist/sentinelsx.exe (one-file, console app)

from PyInstaller.utils.hooks import collect_all

block_cipher = None

datas = [
    ("sentinelsx/config", "config"),
    ("sentinelsx/data/wordlists", "data/wordlists"),
    ("sentinelsx/data/profiles", "data/profiles"),
]

hiddenimports = [
    "sentinelsx.cli.main",
    "sentinelsx.cli.commands",
    "sentinelsx.cli.commands.admin_cmd",
    "sentinelsx.cli.commands.defensive_cmd",
    "sentinelsx.cli.commands.exploit_cmd",
    "sentinelsx.cli.commands.password_cmd",
    "sentinelsx.cli.commands.recon_cmd",
    "sentinelsx.cli.commands.report_cmd",
    "sentinelsx.cli.commands.scan_cmd",
    "sentinelsx.cli.commands.transform_cmd",
    "sentinelsx.core.audit",
    "sentinelsx.core.auth",
    "sentinelsx.core.config",
    "sentinelsx.core.crypto",
    "sentinelsx.core.database",
    "sentinelsx.core.logger",
    "sentinelsx.core.utils",
    "sentinelsx.modules.automation",
    "sentinelsx.modules.automation.scheduler",
    "sentinelsx.modules.automation.workflow",
    "sentinelsx.modules.data_ops",
    "sentinelsx.modules.data_ops.crypto_ops",
    "sentinelsx.modules.data_ops.encodings",
    "sentinelsx.modules.data_ops.hashing",
    "sentinelsx.modules.data_ops.recipe_engine",
    "sentinelsx.modules.defensive",
    "sentinelsx.modules.defensive.hardening",
    "sentinelsx.modules.defensive.incident_response",
    "sentinelsx.modules.defensive.threat_detection",
    "sentinelsx.modules.defensive.vuln_assessment",
    "sentinelsx.modules.exploit",
    "sentinelsx.modules.exploit.exploit_engine",
    "sentinelsx.modules.exploit.payload_gen",
    "sentinelsx.modules.exploit.session_manager",
    "sentinelsx.modules.network",
    "sentinelsx.modules.network.native_scanner",
    "sentinelsx.modules.network.results_parser",
    "sentinelsx.modules.password",
    "sentinelsx.modules.password.brute_force",
    "sentinelsx.modules.password.generator",
    "sentinelsx.modules.password.hash_cracker",
    "sentinelsx.modules.password.wordlists",
    "sentinelsx.modules.recon",
    "sentinelsx.modules.recon.dns",
    "sentinelsx.modules.recon.subdomains",
    "sentinelsx.modules.recon.tech_detect",
    "sentinelsx.modules.recon.whois",
    "sentinelsx.modules.recon._facade",
    "sentinelsx.modules.reporting",
    "sentinelsx.modules.reporting.html_report",
    "sentinelsx.modules.reporting.json_export",
    "sentinelsx.modules.reporting.pdf_report",
    "sentinelsx.modules.reporting._data",
]

# Collect package data that PyInstaller may otherwise miss (e.g. yaml).
for pkg in ("yaml", "jinja2"):
    d, b, h = collect_all(pkg)
    datas += d
    hiddenimports += h

a = Analysis(
    ["launcher.py"],
    pathex=["."],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "pandas"],
    noarchive=False,
    block_cipher=block_cipher,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="sentinelsx",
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
    icon="sentinelsx/data/profiles/sentinelsx.ico",
)