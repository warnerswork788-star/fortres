"""Standalone authorization API / PDP (fortress/authz.py). Drives the ASGI handler directly and asserts it reuses
the SAME policy engine the gate enforces: allow/deny by group, anonymous denial, longest-path precedence via the
default, shadow rules surfaced, 503 with no policy, 400 on bad input."""
import asyncio
import json
import os
import sys

os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
os.environ.setdefault("TEST_STORE", "memory")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress import authz as Z     # noqa: E402
from fortress import policy         # noqa: E402


def _load(rules, default="allow", loaded=True):
    policy.RULES = rules
    policy.POLICY = loaded            # policy.enabled() -> bool(POLICY)
    Z.POLICY_DEFAULT = default        # authz() reads this module-global when calling decide_with


async def _call(payload):
    scope = {"type": "http", "path": "/x", "method": "POST", "headers": []}
    sent = []

    async def receive():
        return {"type": "http.request", "body": json.dumps(payload).encode(), "more_body": False}

    async def send(m):
        sent.append(m)

    await Z.authz(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    bodyb = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, json.loads(bodyb or b"{}")


def call(payload):
    return asyncio.new_event_loop().run_until_complete(_call(payload))


ADMIN_RULE = [{"path": "/admin", "methods": ["*"], "require": {"groups": ["admins"]}}]


def test_allow_when_group_matches():
    _load(ADMIN_RULE)
    st, b = call({"resource": "/admin/users", "action": "GET", "subject": {"groups": ["admins"]}})
    assert st == 200 and b["allow"] is True and b["reason"] == "rule:/admin" and b["shadow"] is False


def test_deny_when_group_missing():
    _load(ADMIN_RULE)
    st, b = call({"resource": "/admin", "action": "GET", "subject": {"groups": ["users"]}})
    assert st == 200 and b["allow"] is False and b["reason"] == "rule:/admin"


def test_anonymous_cannot_satisfy_attribute_rule():
    _load(ADMIN_RULE)
    st, b = call({"resource": "/admin", "action": "GET"})          # no subject => anonymous
    assert st == 200 and b["allow"] is False


def test_unmatched_path_uses_default():
    _load(ADMIN_RULE, default="allow")
    assert call({"resource": "/public", "action": "GET"})[1] == {"allow": True, "reason": "default", "shadow": False}
    _load(ADMIN_RULE, default="deny")
    assert call({"resource": "/public", "action": "GET"})[1]["allow"] is False


def test_shadow_rule_allows_but_flags():
    _load([{"path": "/beta", "methods": ["*"], "require": {"groups": ["pilot"]}, "shadow": True}])
    st, b = call({"resource": "/beta", "action": "POST", "subject": {"groups": ["nope"]}})
    assert st == 200 and b["allow"] is True and b["shadow"] is True and b["reason"] == "shadow:rule:/beta"


def test_503_without_policy():
    _load([], loaded=False)
    assert call({"resource": "/a", "action": "GET"})[0] == 503


def test_400_on_bad_input():
    _load(ADMIN_RULE)
    assert call({"resource": "notapath", "action": "GET"})[0] == 400      # resource must start with '/'
    assert call({"action": "GET"})[0] == 400                              # resource missing
