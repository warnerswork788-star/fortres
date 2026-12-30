"""Per-route authorization policy (Zero-Trust).

Fortress's other layers answer *is this a real, verified client?*. The policy engine answers the next question:
*is THIS identity allowed to reach THIS path+method?* Identity comes from the OIDC/SSO login (a signed, session-
bound identity cookie carrying sub / email / groups / roles). Rules live in a JSON ``POLICY_FILE``:

    {"rules": [
      {"path": "/admin",   "methods": ["*"],         "require": {"groups": ["admins"]}},
      {"path": "/reports", "methods": ["GET"],        "require": {"roles": ["analyst"], "domains": ["acme.com"]}},
      {"path": "/api",                                "require": {"authenticated": true}}
    ]}

Matching: the **longest** matching path prefix whose method list covers the request wins. Within a `require`
dimension the identity needs ANY one value (member of admins OR …); across dimensions it needs ALL present
dimensions (a group AND a domain). `authenticated: true` just requires a logged-in identity. Unlisted paths are
allowed unless ``POLICY_DEFAULT=deny``. OFF unless ``POLICY_FILE`` is set.
"""
import base64
import json
import time

from .config import (POLICY, POLICY_FILE, POLICY_DEFAULT, POLICY_GROUPS_CLAIM, POLICY_ROLES_CLAIM)
from .helpers import _h, _h_valid, canon, canon_rule, path_under

RULES = []
if POLICY:
    with open(POLICY_FILE, encoding="utf-8") as _f:
        _doc = json.load(_f)
    RULES = _doc["rules"] if isinstance(_doc, dict) else _doc


def enabled():
    return bool(POLICY)


def _b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def identity_from_claims(claims):
    """Project an OIDC id_token's claims into the identity we store and authorize on."""
    return {
        "sub": claims.get("sub") or "",
        "email": (claims.get("email") or "").lower(),
        "groups": [str(g) for g in _as_list(claims.get(POLICY_GROUPS_CLAIM))],
        "roles": [str(r) for r in _as_list(claims.get(POLICY_ROLES_CLAIM))],
    }


def issue_identity(sid, identity, ttl):
    """A signed, session-bound identity cookie value. Bound to sid, so it is useless with any other session."""
    now = int(time.time())
    payload = _b64e(json.dumps({"s": identity.get("sub", ""), "e": identity.get("email", ""),
                                "g": list(identity.get("groups", [])), "r": list(identity.get("roles", [])),
                                "iat": now, "exp": now + ttl}, separators=(",", ":")).encode())
    return payload + "." + _h("identity", sid, payload)


def identity_of(token, sid):
    """Verify a session-bound identity cookie; return the identity dict, or None if absent/forged/expired."""
    payload, _, sig = (token or "").partition(".")
    if not payload or not sig or not sid or not _h_valid(sig, "identity", sid, payload):
        return None
    try:
        d = json.loads(_b64d(payload))
    except Exception:
        return None
    if not isinstance(d, dict) or int(d.get("exp", 0)) < int(time.time()):
        return None
    return {"sub": d.get("s") or "", "email": (d.get("e") or "").lower(),
            "groups": d.get("g") or [], "roles": d.get("r") or [], "iat": int(d.get("iat", 0) or 0)}


def _satisfies(identity, require):
    """True if `identity` meets this rule's requirements."""
    if require.get("authenticated") and not identity:
        return False
    dims = {k: require[k] for k in ("groups", "roles", "emails", "domains") if require.get(k)}
    if not dims:
        return True                                      # authenticated-only (or empty) requirement already met
    if not identity:
        return False                                     # anonymous can never satisfy an attribute requirement
    email = (identity.get("email") or "").lower()
    domain = email.rsplit("@", 1)[-1] if "@" in email else ""
    have = {
        "groups": {str(x) for x in identity.get("groups", [])},
        "roles": {str(x) for x in identity.get("roles", [])},
        "emails": {email} if email else set(),
        "domains": {domain} if domain else set(),
    }
    for dim, wanted in dims.items():
        if dim in ("emails", "domains"):
            ok = {str(x).lower() for x in wanted} & have[dim]          # case-insensitive by standard
        else:
            # Groups and roles are opaque IdP identifiers: exact match. v31 lower-cased both sides, so a user who
            # could create or join "Admins" (an IdP that treats it as distinct from "admins") satisfied "admins".
            ok = {str(x) for x in wanted} & have[dim]
        if not ok:
            return False
    return True


def _path_matches(rule_path, path, canonical=None):
    """Segment-boundary prefix match in CANONICAL form (see helpers.path_under): //admin, /./admin, /ADMIN,
    /admin;x=1 and percent-encoded spellings all fall under an /admin rule, as the upstream will route them."""
    return path_under(path, rule_path, canonical)


def decide_with(rules, default, path, method, identity):
    """Pure policy evaluation against an ARBITRARY ruleset -- the engine `decide()` uses, exposed so an offline
    tool (tools/policy_check.py) can test/diff a candidate bundle without loading it as the live policy."""
    best, best_len, c = None, -1, canon(path)
    for r in rules:
        if _path_matches(r["path"], path, c) and ("*" in r.get("methods", ["*"]) or method in r.get("methods", ["*"])):
            rl = len(canon_rule(r["path"]))           # precedence by the canonical rule, not its spelling
            if best is None or rl > best_len:
                best, best_len = r, rl
    if best is None:
        return (default != "deny", "default")
    if _satisfies(identity, best.get("require", {})):
        return (True, "rule:" + best["path"])
    # The matched rule would DENY. If it is a shadow (audit-only) rule, allow anyway but flag it so the caller
    # records a "would-block" -- this lets a new restrictive rule be measured live while the rest of the policy
    # keeps enforcing. Otherwise, enforce the denial.
    if best.get("shadow"):
        return (True, "shadow:rule:" + best["path"])
    return (False, "rule:" + best["path"])


def decide(path, method, identity):
    """Return (allow: bool, reason: str) for this request under the loaded policy."""
    return decide_with(RULES, POLICY_DEFAULT, path, method, identity)
