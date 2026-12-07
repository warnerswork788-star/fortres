"""tools/ai_review.py without a network: reading the findings out of a model's answer, retrying a busy model, and
the report it writes."""
import json
import os
import sys

import pytest

pytest.importorskip("openrouter")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import ai_review as AR  # noqa: E402
import openrouter_ask as OA  # noqa: E402

ONE = {"title": "Ban skipped", "severity": "HIGH", "lines": "10-12", "attack": "send X", "why": "y", "fix": "z"}


@pytest.mark.parametrize("answer,expect", [
    ("[]", []),
    ("Here you go:\n```json\n[%s]\n```\nDone." % json.dumps(ONE), 1),
    ("<think>maybe [1, 2]?</think>[%s]" % json.dumps(ONE), 1),
    ("no problems found", None),
    ("[not json", None),
    ('{"title": "x"}', None),
    ("Lines [10] and [12] matter:\n[%s]" % json.dumps(ONE), 1),
    ("It returns [] when empty. Findings:\n[%s]" % json.dumps(ONE), 1),
])
def test_findings_read_from_the_answer(answer, expect):
    got = AR.parse(answer)
    if isinstance(expect, int):
        assert len(got) == expect and got[0]["severity"] == "high" and got[0]["title"] == "Ban skipped"
    else:
        assert got == expect


def test_odd_severities_and_non_objects_are_tidied():
    got = AR.parse(json.dumps([{"title": "a", "severity": "critical!"}, "text", {"severity": "high"}]))
    assert got == [{"title": "a", "lines": "", "attack": "", "why": "", "fix": "", "severity": "low"}]


def test_busy_model_retried_then_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(AR.time, "sleep", lambda s: None)
    calls = []

    def ask(question, models, key, **kw):
        calls.append(kw)
        if len(calls) < 3:
            raise OA.AskError("OpenRouter answered 429: rate limited", 429)
        return "[%s]" % json.dumps(ONE), "m/x:free"
    p = tmp_path / "mod.py"
    p.write_text("x = 1\n")
    found, used, _ = AR.review(str(p), ["m/x:free"], ask=ask)
    assert len(found) == 1 and used == "m/x:free" and len(calls) == 3
    assert "Fortress" in calls[0]["instructions"]


def test_bad_key_not_retried(tmp_path):
    calls = []

    def ask(question, models, key, **kw):
        calls.append(1)
        raise OA.AskError("OpenRouter answered 401: not accepted", 401)
    p = tmp_path / "mod.py"
    p.write_text("x = 1\n")
    found, used, err = AR.review(str(p), ["m"], ask=ask)
    assert found is None and "401" in err and len(calls) == 1


def test_report_lists_findings_and_skipped_modules(tmp_path):
    AR.write_report(str(tmp_path), [
        {"module": "a.py", "model": "m", "findings": AR.parse(json.dumps([ONE])), "error": None},
        {"module": "b.py", "model": None, "findings": None, "error": "rate limited"}])
    md = (tmp_path / "findings.md").read_text()
    assert "[high] Ban skipped (lines 10-12)" in md and "Not reviewed: rate limited" in md
    assert json.loads((tmp_path / "findings.json").read_text())[0]["module"] == "a.py"


def test_every_module_is_reviewed_by_default():
    mods = AR.modules([])
    assert "fortress/middleware.py" in mods and "fortress_app.py" in mods
    assert not any(m.endswith("__init__.py") for m in mods)
