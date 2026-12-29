"""The threat-model assumptions ledger must stay valid and in sync with the code: every 'enforced' claim points
to module + test files that exist (so a claim can't outlive the defense it describes)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tools import assumptions   # noqa: E402


def test_ledger_is_valid_and_evidence_exists():
    ok, problems = assumptions.check()
    assert ok, problems


def test_every_boundary_is_represented():
    data = assumptions.load()
    seen = {a["boundary"] for a in data["assumptions"]}
    assert seen == set(data["boundaries"])      # no dead boundary, no undeclared one


def test_render_is_nonempty_markdown():
    md = assumptions.render()
    assert md.startswith("# Threat-model assumptions ledger")
    assert "Enforced by Fortress" in md and "Required of the TLS terminator" in md
