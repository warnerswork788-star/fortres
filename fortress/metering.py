"""Fortress: per-tenant metering + quota (Gate 1, increment 2). Part of the fortress package; see fortress_app.py.

Multi-tenant only, and off entirely when no tenant is bound (single-tenant: every function is a no-op). Usage is
counted in the SAME tenant-namespaced store the rest of the gate uses, so each tenant's counters are isolated for
free (key meter:<kind>:<bucket> becomes t:<id>:meter:<kind>:<bucket>).

Two things this gives the product layer:
  * Quota -- a tenant's plan can cap requests/day (tenant.policy["quota_day"]); over the cap the gate answers 429
    for that tenant only, until the day rolls over.
  * Billing -- the per-day and per-month counters are the usage record a billing pipeline reads (via the admin
    usage readout) to meter plans / invoice. No external billing SDK or key lives in the gate.

Metering must NEVER break the gate: every store error here is swallowed (fail-open on counting), exactly like a
best-effort metric. Quota enforcement, by contrast, is a normal gate decision and rides the store's usual
fail-closed/fail-open behaviour via the caller.
"""
from __future__ import annotations

import time

from .stores import StoreDown, store
from . import tenancy

# counters are kept well past their period so a billing run can read a closed period before it is purged
_DAY_TTL = 45 * 86400
_MONTH_TTL = 400 * 86400


def _buckets(now=None):
    t = time.gmtime(now if now is not None else time.time())
    return "%04d%02d%02d" % (t.tm_year, t.tm_mon, t.tm_mday), "%04d%02d" % (t.tm_year, t.tm_mon)


def quota_day():
    """The active tenant's daily request cap, or 0 for unlimited / no tenant."""
    t = tenancy.current()
    if t is None:
        return 0
    try:
        return max(0, int(t.policy.get("quota_day", 0) or 0))
    except (TypeError, ValueError):
        return 0


async def count_request(now=None):
    """Record one request for the active tenant and return its running daily total (0 when no tenant is bound).
    Fail-open: a store problem here returns 0 and never raises, so metering can't take the gate down."""
    if tenancy.current() is None:
        return 0
    day, month = _buckets(now)
    try:
        n = await store.incr("meter:req:" + day, _DAY_TTL, 1)
        await store.incr("meter:req:m:" + month, _MONTH_TTL, 1)
        return n
    except StoreDown:
        return 0


async def usage(period="day", now=None):
    """Read the active tenant's request count for the current day (or month). For admin / billing readout."""
    if tenancy.current() is None:
        return 0
    day, month = _buckets(now)
    key = "meter:req:" + day if period == "day" else "meter:req:m:" + month
    try:
        return int(await store.get(key) or 0)
    except StoreDown:
        return 0


async def snapshot(registry, period="month", now=None):
    """Per-tenant usage across all tenants, for a billing export: {tenant_id: count}. Binds each tenant in turn so
    each read hits that tenant's own namespace. Read-only; safe to call from an admin/billing job."""
    out = {}
    for t in registry.tenants:
        tok = tenancy.use(t)
        try:
            out[t.id] = await usage(period, now)
        finally:
            tenancy.reset(tok)
    return out
