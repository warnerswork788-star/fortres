"""Fortress: AI / agent governance.

A gateway blocks or allows; a platform GOVERNS. This turns a recognised non-human client -- an AI crawler, a
partner's automation, an LLM agent -- into a first-class IDENTITY with a budget, instead of an anonymous request
to block. An agent's identity is established one of two ways:

  * Agent PASSPORT -- a signed bearer token the operator issues to a trusted agent/partner: an HMAC over the
    agent id + expiry, keyed by the SAME rotating keyring as sessions (helpers._h), so it is tenant-bound (a
    passport minted for one tenant can never verify for another) and survives a key rotation until it expires.
    Strong, DNS-free, time-boxed. Presented in the AGENT_PASSPORT_HEADER.
  * REGISTRY match -- a configured agent recognised by a User-Agent token (AGENTS). Weaker (a UA is spoofable),
    so it is only a CLASSIFICATION; pair it with a passport, or with crawlers.verified_crawler DNS at the gate,
    before trusting it for anything that grants access.

Once identified, the agent id is exposed to the request context (so policy/logging/metering can see it) and
metered against a per-agent daily BUDGET -- over budget answers 429 -- reusing the same store counters the
tenant quota uses (so budgets are tenant-isolated for free). Off entirely unless AGENTS or AGENT_PASSPORT is set.
"""
from __future__ import annotations

import time

from .config import AGENTS, AGENT_PASSPORT, AGENT_PASSPORT_HEADER, AGENT_BUDGET_DAY
from .helpers import _h, _h_valid
from .stores import StoreDown, store

_PASSPORT_TTL_MAX = 400 * 86400          # a passport cannot outlive this, whatever ttl is asked for


def enabled():
    return bool(AGENTS) or AGENT_PASSPORT


def mint_passport(agent_id, ttl=30 * 86400):
    """Issue a signed passport for `agent_id`, valid `ttl` seconds (capped). Operator tool: hand it to a trusted
    agent, which then sends it in the AGENT_PASSPORT_HEADER. Bound to the active tenant's current key."""
    agent_id = str(agent_id).strip()
    if not agent_id or ":" in agent_id:
        raise ValueError("agent id must be non-empty and must not contain ':'")
    exp = int(time.time()) + max(1, min(int(ttl), _PASSPORT_TTL_MAX))
    return "%s:%d:%s" % (agent_id, exp, _h("agent-passport", agent_id, str(exp)))


def passport_agent(token):
    """The agent id a well-formed, unexpired, correctly-signed passport names -- else None."""
    if not token or token.count(":") != 2:
        return None
    agent_id, exp, sig = token.split(":", 2)
    try:
        if int(exp) <= int(time.time()):
            return None
    except ValueError:
        return None
    return agent_id if (agent_id and _h_valid(sig, "agent-passport", agent_id, exp)) else None


def _registry():
    """{agent_id: spec} from AGENTS, ignoring malformed entries."""
    return {str(k): v for k, v in (AGENTS or {}).items() if isinstance(v, dict)}


def identify(headers, ua):
    """(agent_id, how) for this request, or (None, ""). A valid PASSPORT wins (strong); otherwise a UA-registry
    match (a classification only). `headers` is the lower-cased header mapping. No DNS here -- the gate adds
    crawlers.verified_crawler where a registry match must be address-verified."""
    if AGENT_PASSPORT:
        aid = passport_agent(headers.get(AGENT_PASSPORT_HEADER, ""))
        if aid:
            return aid, "passport"
    if AGENTS:
        u = (ua or "").lower()
        for aid, spec in _registry().items():
            tok = str(spec.get("ua", "")).strip().lower()
            if tok and tok in u:
                return aid, "ua"
    return None, ""


def budget_day(agent_id):
    """This agent's daily request cap (its own AGENTS entry, else the AGENT_BUDGET_DAY default; 0 = unlimited)."""
    try:
        return max(0, int(_registry().get(agent_id, {}).get("budget_day", AGENT_BUDGET_DAY) or 0))
    except (TypeError, ValueError):
        return AGENT_BUDGET_DAY


async def over_budget(agent_id):
    """Count one request for `agent_id` and return True once it has EXCEEDED its daily budget (0 = unlimited).
    Fail-open on a store outage: a budget is a product control, not a safety control (the gate's own limits and
    auth still apply). The counter is tenant-namespaced by the store wrapper, like the tenant quota."""
    cap = budget_day(agent_id)
    if cap <= 0:
        return False
    day = time.strftime("%Y%m%d", time.gmtime())
    try:
        return await store.incr("agent:b:%s:%s" % (agent_id, day), 2 * 86400, 1) > cap
    except StoreDown:
        return False
