"""attacks/ai_attack.py breach checks, without a network: only what the harness can prove counts as a finding,
and the model's plan is read out of whatever wrapping it comes in."""
import json
import os
import sys

import pytest

pytest.importorskip("openrouter")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "attacks"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import ai_attack as AA  # noqa: E402


def test_reaching_the_app_is_a_bypass():
    hit = [{"target": "/account"}]
    assert AA.classify({"method": "GET", "path": "/account"}, 200, hit) == [
        ("BYPASS", "reached the app at /account")]


@pytest.mark.parametrize("target", ["/webhooks/stripe", "/public-api/", "/public-api/items?x=1"])
def test_open_paths_are_not_a_bypass(target):
    assert AA.classify({"method": "GET", "path": target}, 200, [{"target": target}]) == []


def test_dot_segments_into_the_app_through_an_open_path():
    # reaches /webhooks/stripe in the URL but reads as /admin after the path is normalised
    hit = [{"target": "/public-api/../admin"}]
    found = AA.classify({"method": "GET", "path": "/public-api/../admin"}, 200, hit)
    assert ("BYPASS", "reached the app at /public-api/../admin") in found


def test_500_is_an_error_finding():
    assert ("ERROR", "Fortress answered 500") in AA.classify({"method": "GET", "path": "/"}, 500, [])


def test_admin_success_without_token_is_a_finding():
    found = AA.classify({"method": "POST", "path": "/security/admin/ban"}, 200, [])
    assert found == [("ADMIN", "admin action answered 200 without the token")]
    # a plain refused GET is not a finding
    assert AA.classify({"method": "GET", "path": "/security/admin/ban"}, 403, []) == []


def test_nothing_proven_is_no_finding():
    assert AA.classify({"method": "GET", "path": "/account"}, 403, []) == []


def test_request_is_made_safe():
    req = AA.clean({"method": "post", "path": "no-slash", "headers": {"X": "y", "Content-Length": "9",
                    "bad\nname": "v"}, "body": "hi"})
    assert req["method"] == "POST" and req["path"] == "/no-slash" and req["body"] == "hi"
    assert "X" in req["headers"] and "Content-Length" not in req["headers"] and "bad\nname" not in req["headers"]
    assert AA.clean("not a dict") is None


@pytest.mark.parametrize("answer", [
    '{"thinking": "t", "requests": [{"path": "/a"}]}',
    'Here is my move:\n```json\n{"thinking": "t", "requests": [{"path": "/a"}]}\n```',
    '<think>let me try {"x":1}</think>\n{"thinking": "t", "requests": [{"path": "/a"}]}',
])
def test_plan_read_from_wrapping(answer):
    p = AA.plan(answer)
    assert p["requests"][0]["path"] == "/a"


@pytest.mark.parametrize("answer", ['no json', '{"thinking": "t"}', '{not json'])
def test_no_plan(answer):
    assert AA.plan(answer) is None


def test_norm_decodes_and_collapses():
    assert AA.norm("/public-api/%2e%2e/admin") == "/admin"
    assert AA.norm("/a/b/../c") == "/a/c"
    assert AA.norm("/x/") == "/x/"
