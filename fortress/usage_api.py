"""Fortress: usage-metering ingestion API.

Lets a trusted backend report its OWN business usage to Fortress, which aggregates it per-tenant per-period in
the same tenant-isolated store that backs quota and the billing export -- so one auditable usage record drives
both rate-limiting and invoicing, with no billing SDK in the gate:

    POST /.fortress/meter   (Authorization: Bearer METER_TOKEN)
        {"tenant": "acme", "metric": "tokens", "quantity": 1500}
     -> {"ok": true, "tenant": "acme", "metric": "tokens", "daily_total": 41200}

Multi-tenant only (usage is tenant-scoped). The bearer token is trusted to name the tenant on whose behalf the
usage is recorded. Off unless METER_TOKEN is set; the token check lives in the gate beside the admin endpoint.
"""
from __future__ import annotations

import json

from starlette.responses import JSONResponse

from . import metering
from . import tenancy
from .config import MULTI_TENANT

_MAX_BODY = 4096


async def meter(scope, receive, send):
    async def reply(status, body):
        await JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})(scope, receive, send)

    if not MULTI_TENANT:
        return await reply(409, {"detail": "metering requires multi-tenant mode"})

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

    tid, metric, qty = data.get("tenant"), data.get("metric"), data.get("quantity", 1)
    if not (isinstance(tid, str) and isinstance(metric, str)):
        return await reply(400, {"detail": "tenant (str) and metric (str) required."})
    if not metering._ok_metric(metric):
        return await reply(400, {"detail": "invalid metric name (lowercase [a-z0-9_-.], <=64 chars)"})
    if not isinstance(qty, int) or isinstance(qty, bool):      # strict: reject "5", 1.5, true -- no coercion
        return await reply(400, {"detail": "quantity must be an integer"})
    if not 1 <= qty <= 10 ** 9:
        return await reply(400, {"detail": "quantity out of range"})
    t = tenancy.registry.get(tid)
    if t is None:
        return await reply(404, {"detail": "unknown tenant"})

    tok = tenancy.use(t)
    try:
        total = await metering.record(metric, qty)
    finally:
        tenancy.reset(tok)
    return await reply(200, {"ok": True, "tenant": tid, "metric": metric, "daily_total": total})
