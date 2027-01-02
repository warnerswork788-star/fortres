"""Fortress: standalone authorization API (Policy Decision Point).

A gateway decides access for the requests that pass THROUGH it. A PDP answers the same question for any service
that asks: *may this subject take this action on this resource?* This turns Fortress's per-route Zero-Trust policy
(``fortress/policy.py``) into an authorization layer other services call over HTTP -- instead of every service
re-implementing allow/deny -- and, crucially, decisions reuse the SAME engine and the SAME rules the gate
enforces, so the PDP and the gate can never drift.

    POST /.fortress/authz          (Authorization: Bearer AUTHZ_TOKEN)
        {"resource": "/reports/q3", "action": "GET",
         "subject": {"sub": "u1", "email": "a@acme.com", "groups": ["analyst"], "roles": []}}
     -> {"allow": true, "reason": "rule:/reports", "shadow": false}

``resource`` maps to the policy path, ``action`` to the method, ``subject`` to an identity in the same shape the
gate authorizes on (an empty / absent subject is anonymous). Every decision is audited. The endpoint is enabled
only when ``AUTHZ_TOKEN`` is set AND a ``POLICY_FILE`` is loaded; the bearer-token check lives in the gate next to
the admin / metrics endpoints.
"""
from __future__ import annotations

import json
import logging

from starlette.responses import JSONResponse

from . import policy
from .config import CTRL, POLICY_DEFAULT
from .observability import security_event
from .pathrules import canon

_MAX_BODY = 8192


def enabled():
    """The gate also requires AUTHZ_TOKEN; here we only know whether there is a policy to decide against."""
    return policy.enabled()


def _identity(subject):
    """A subject object -> the identity dict the policy engine authorizes on. A non-empty subject is an
    authenticated principal; {} (or absent) is anonymous (handled by the caller)."""
    def _strs(v):
        return [str(x) for x in v] if isinstance(v, (list, tuple)) else ([str(v)] if v else [])
    return {"sub": str(subject.get("sub") or ""), "email": str(subject.get("email") or "").lower(),
            "groups": _strs(subject.get("groups")), "roles": _strs(subject.get("roles"))}


async def authz(scope, receive, send):
    async def reply(status, body):
        await JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})(scope, receive, send)

    body = b""
    while True:
        m = await receive()
        body += m.get("body", b"")
        if len(body) > _MAX_BODY:
            return await reply(413, {"detail": "Payload too large."})
        if not m.get("more_body"):
            break
    try:
        data = json.loads(body or b"{}")
        if not isinstance(data, dict):
            raise ValueError
    except ValueError:
        return await reply(400, {"detail": "JSON object expected."})

    if not policy.enabled():
        return await reply(503, {"detail": "No policy loaded."})

    resource, action, subject = data.get("resource"), data.get("action", "GET"), data.get("subject") or {}
    if not (isinstance(resource, str) and resource.startswith("/")
            and isinstance(action, str) and action and isinstance(subject, dict)):
        return await reply(400, {"detail": "resource (path starting with '/'), action (method), subject (object)."})
    # Mirror the gate: a path carrying control characters (e.g. a decoded %00) is rejected, never authorized --
    # otherwise the PDP would 'allow' a request the gate would 400, which is exactly the PDP<->gate drift this
    # endpoint promises never to have. Check the raw resource and its canonical (decoded) form.
    if CTRL.search(resource) or CTRL.search(canon(resource)):
        return await reply(400, {"detail": "resource contains control characters"})

    identity = _identity(subject) if subject else None
    allow, reason = policy.decide_with(policy.RULES, POLICY_DEFAULT, resource, action.upper(), identity)
    security_event("authz", logging.INFO, "authz %s %s sub=%s -> %s (%s)", action.upper(), resource,
                   (subject.get("sub") or subject.get("email") or "-"), "allow" if allow else "deny", reason,
                   action=action.upper(), decision=("allow" if allow else "deny"))
    return await reply(200, {"allow": bool(allow), "reason": reason, "shadow": reason.startswith("shadow:")})
