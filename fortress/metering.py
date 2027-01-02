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

import string
import time

from .stores import StoreDown, store
from . import tenancy

_METRIC_OK = set(string.ascii_lowercase + string.digits + "_-.")


def _ok_metric(m):
    """A usage metric name is lowercase [a-z0-9_-.] up to 64 chars -- no ':' so it can't break the store key."""
    return bool(m) and len(m) <= 64 and all(c in _METRIC_OK for c in m)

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


# --- arbitrary usage metrics + priced billing -----------------------------------------------------------------
# count_request/usage above meter gateway REQUESTS. These let the app report its OWN business metrics (tokens,
# jobs, GB, ...) through Fortress, so one tenant-isolated, auditable usage store backs both rate-limiting and
# invoicing. A metric is just another `kind` in the meter:<kind>:<bucket> key space the module already uses.

async def record(metric, qty=1, now=None):
    """Record `qty` units of an arbitrary usage `metric` for the active tenant; returns its running daily total
    (0 when no tenant is bound or metric/qty is invalid). Fail-open, exactly like count_request."""
    if tenancy.current() is None or not _ok_metric(metric):
        return 0
    if not isinstance(qty, int) or isinstance(qty, bool) or qty < 1 or qty > 10 ** 9:
        return 0          # strict int: no silent "5"->5 / 1.5->1 coercion into a billing counter
    day, month = _buckets(now)
    try:
        n = await store.incr("meter:%s:%s" % (metric, day), _DAY_TTL, qty)
        await store.incr("meter:%s:m:%s" % (metric, month), _MONTH_TTL, qty)
        return n
    except StoreDown:
        return 0


async def usage_of(metric, period="month", now=None):
    """The active tenant's count for an arbitrary metric over the current day or month."""
    if tenancy.current() is None or not _ok_metric(metric):
        return 0
    day, month = _buckets(now)
    key = "meter:%s:%s" % (metric, day) if period == "day" else "meter:%s:m:%s" % (metric, month)
    try:
        return int(await store.get(key) or 0)
    except StoreDown:
        return 0


async def metrics_snapshot(registry, metrics, period="month", now=None):
    """Per-tenant {metric: count} for the given metric list, binding each tenant's namespace in turn."""
    out = {}
    for t in registry.tenants:
        tok = tenancy.use(t)
        try:
            out[t.id] = {m: await usage_of(m, period, now) for m in metrics if _ok_metric(m)}
        finally:
            tenancy.reset(tok)
    return out


def cost(usage_map, rates):
    """Sum(qty * unit-price) for a tenant's usage against a rate card {metric: price_per_unit}. Unpriced metrics
    contribute 0."""
    total = 0.0
    for m, q in usage_map.items():
        try:
            total += float(q) * float(rates.get(m, 0) or 0)
        except (TypeError, ValueError):
            pass
    return round(total, 6)


async def billing(registry, period="month", rates=None, now=None, extra_metrics=()):
    """Costed per-tenant export: {tenant_id: {"usage": {metric: qty}, "cost": <rate-card total>}}. Bills every
    metric named in the rate card, plus `req` and any `extra_metrics`."""
    rates = rates or {}
    metrics = sorted(set(rates) | {"req"} | {m for m in extra_metrics if _ok_metric(m)})
    snap = await metrics_snapshot(registry, metrics, period, now)
    return {tid: {"usage": u, "cost": cost(u, rates)} for tid, u in snap.items()}
