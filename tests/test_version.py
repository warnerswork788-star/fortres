"""The reported version is RESOLVED, not a hand-edited constant, so `fortress version` can never drift from the
release tag again. Order: $FORTRESS_VERSION -> a bundled VERSION file (written from the tag at release-build time)
-> `git describe` in a checkout -> "dev"."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import fortress_main as M  # noqa: E402


def test_env_override_wins(monkeypatch):
    monkeypatch.setenv("FORTRESS_VERSION", "v99")
    assert M._detect_version() == "v99"


def test_version_file_is_read(monkeypatch):
    """What the frozen release binary relies on: a VERSION file next to the module is reported verbatim."""
    monkeypatch.delenv("FORTRESS_VERSION", raising=False)
    path = os.path.join(ROOT, "VERSION")
    existed = os.path.exists(path)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("v42\n")
        assert M._detect_version() == "v42"
    finally:
        if not existed:
            os.unlink(path)


def test_always_returns_nonempty(monkeypatch):
    """With no override and no VERSION file, it still yields something truthy (git describe or 'dev') -- never
    crashes, never empty."""
    monkeypatch.delenv("FORTRESS_VERSION", raising=False)
    path = os.path.join(ROOT, "VERSION")
    if not os.path.exists(path):
        v = M._detect_version()
        assert isinstance(v, str) and v.strip()


def test_version_command_prints_and_exits_zero(monkeypatch, capsys):
    monkeypatch.setenv("FORTRESS_VERSION", "vTEST")
    rc = M.COMMANDS["version"]([])
    out = capsys.readouterr().out
    assert rc == 0 and out.strip() == "Fortress vTEST"
