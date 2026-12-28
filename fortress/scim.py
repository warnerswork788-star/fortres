"""SCIM 2.0 deprovisioning receiver -> CAE revocation fan-out.

Fortress is a gateway, not a user directory, so it does NOT store a SCIM user database. What it needs from an IdP
(Okta / Entra ID / ...) is the *lifecycle signal*: when a user is deprovisioned or deactivated, evict their
sessions everywhere, now. This endpoint consumes the SCIM /Users lifecycle operations an IdP sends and turns a
deactivate/delete into a CAE revocation (see fortress/cae.py, #89) -- fleet-wide within seconds.

Enabled only when SCIM_TOKEN is set (bearer auth) AND OIDC is on (CAE needs a subject). Source-restricted by
ADMIN_NETWORKS, like the admin API. Because Fortress keeps no SCIM id<->subject map, the subject it revokes is,
in order of preference, the resource's userName, its primary email, or the id in the URL -- so configure the
IdP's SCIM userName/externalId to the same identifier Fortress sees as the OIDC subject (email or sub).

This is intentionally a thin, stateless adapter: creates/updates of active users are acknowledged as no-ops
(Fortress has nothing to store); only deactivation/deletion does anything. Reads/filters return "not found" /
empty so the IdP proceeds normally.
"""
import json
import logging

from fastapi.responses import JSONResponse

from .config import SCIM_PATH
from . import cae
from .observability import security_event, ALERTS

log = logging.getLogger("fortress.scim")
_CT = "application/scim+json"
_MAX_BODY = 256 * 1024


def enabled():
    return cae.enabled()        # SCIM_TOKEN gating is enforced at the router; CAE (OIDC) is the hard requirement


async def _read_body(receive):
    buf, size = b"", 0
    while True:
        msg = await receive()
        buf += msg.get("body", b"")
        size += len(buf)
        if size > _MAX_BODY:
            raise ValueError("body too large")
        if not msg.get("more_body"):
            return buf


def _subject(resource, url_id):
    """The identifier to revoke: userName, else primary/first email, else the URL id."""
    if isinstance(resource, dict):
        if isinstance(resource.get("userName"), str) and resource["userName"].strip():
            return resource["userName"].strip()
        emails = resource.get("emails")
        if isinstance(emails, list):
            primary = next((e for e in emails if isinstance(e, dict) and e.get("primary")), None)
            pick = primary or (emails[0] if emails and isinstance(emails[0], dict) else None)
            if pick and isinstance(pick.get("value"), str) and pick["value"].strip():
                return pick["value"].strip()
    return (url_id or "").strip() or None


def _patch_deactivates(body):
    """True if a SCIM PATCH body sets active=false (Okta/Entra deprovision shape)."""
    ops = body.get("Operations") if isinstance(body, dict) else None
    if not isinstance(ops, list):
        return False
    for op in ops:
        if not isinstance(op, dict):
            continue
        path = str(op.get("path", "")).lower()
        val = op.get("value")
        if isinstance(val, dict):                       # {"op":"replace","value":{"active":false}}
            if val.get("active") in (False, "False", "false"):
                return True
        if path == "active" and val in (False, "False", "false"):
            return True
    return False


async def handle(scope, receive, send, who_ip):
    method = scope["method"]
    tail = scope["path"][len(SCIM_PATH):].strip("/")    # e.g. "Users/abc", "ServiceProviderConfig"
    parts = tail.split("/") if tail else []

    async def reply(status, obj):
        return await JSONResponse(obj, status_code=status, media_type=_CT)(scope, receive, send)

    # Discovery endpoints IdPs probe before provisioning.
    if method == "GET" and tail == "ServiceProviderConfig":
        return await reply(200, {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                                 "patch": {"supported": True}, "bulk": {"supported": False},
                                 "filter": {"supported": True, "maxResults": 0},
                                 "changePassword": {"supported": False}, "sort": {"supported": False},
                                 "etag": {"supported": False},
                                 "authenticationSchemes": [{"type": "oauthbearertoken", "name": "OAuth Bearer Token"}]})
    if not parts or parts[0] != "Users":
        return await reply(404, {"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "404"})
    user_id = parts[1] if len(parts) > 1 else None

    # Stateless reads: Fortress is not the directory, so a lookup is "not found" and a filter is empty. The IdP
    # then proceeds to create (a no-op here).
    if method == "GET":
        if user_id:
            return await reply(404, {"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "404",
                                     "detail": "Fortress stores no SCIM users; it consumes deprovision signals only."})
        return await reply(200, {"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                                 "totalResults": 0, "Resources": [], "startIndex": 1, "itemsPerPage": 0})

    if method in ("POST", "PUT", "PATCH"):
        try:
            body = json.loads(await _read_body(receive) or b"{}")
        except ValueError:
            return await reply(400, {"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "400",
                                     "detail": "invalid JSON"})
        deactivate = (_patch_deactivates(body) if method == "PATCH"
                      else body.get("active") in (False, "False", "false"))
        if deactivate:
            subject = _subject(body, user_id)
            if subject:
                await _revoke(subject, who_ip, method)
        # Echo a minimal SCIM user so the IdP is satisfied. active reflects what we were told.
        active = not deactivate
        res = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
               "id": user_id or _subject(body, None) or "unknown",
               "userName": body.get("userName") if isinstance(body, dict) else None, "active": active,
               "meta": {"resourceType": "User"}}
        return await reply(201 if method == "POST" else 200, res)

    if method == "DELETE":
        if user_id:
            await _revoke(user_id, who_ip, "DELETE")
        return await JSONResponse({}, status_code=204, media_type=_CT)(scope, receive, send)

    return await reply(405, {"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "405"})


async def _revoke(subject, who_ip, op):
    used = await cae.revoke(subject)
    security_event("scim", logging.WARNING, "scim %s deprovisioned a subject (ttl=%ds)", op, used,
                   admin=who_ip, action="scim-revoke")
    ALERTS.notify("scim-revoke", "a subject was deprovisioned via SCIM (%s) and revoked" % op, admin=who_ip)
