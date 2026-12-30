# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec: freeze Fortress into ONE drop-in executable (no Python runtime on the host).
# Build:  pyinstaller --clean -y fortress.spec   ->   dist/fortress
# A frozen binary cannot use uvicorn's dynamic "auto" importers, so every submodule they might load is collected
# here; the server entry (fortress_main.serve) also pins loop/ws/http explicitly.
from PyInstaller.utils.hooks import collect_submodules

hidden = []
# Core runtime: the whole app, the tools (for the operator subcommands), and the ASGI/HTTP stack.
for pkg in ("fortress", "tools", "uvicorn", "starlette", "fastapi", "websockets", "h11", "httpx", "httpcore",
            "anyio", "pydantic", "pydantic_core", "click", "certifi", "idna", "sniffio"):
    hidden += collect_submodules(pkg)
# Optional features: bundled when present at build time so OIDC / Redis / WebAuthn work from the binary too.
for pkg in ("authlib", "redis", "webauthn", "cbor2", "cryptography", "opentelemetry"):
    try:
        __import__(pkg)
        hidden += collect_submodules(pkg)
    except Exception:
        pass

a = Analysis(
    ["fortress_main.py"],
    pathex=["."],
    binaries=[],
    datas=[],
    hiddenimports=sorted(set(hidden)),
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "pytest", "hypothesis", "IPython", "test", "unittest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="fortress",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
