"""Fortress Python SDK -- a dependency-free client for the platform HTTP APIs, plus verifiers for the signed
artifacts Fortress emits. Standard library only (urllib / hmac / hashlib / json), so any app can pip-install or
vendor it without pulling a transitive tree.

Ask the gateway for an authorization decision, or report usage:

    from fortress_client import FortressClient
    fc = FortressClient("https://gateway.example.com", authz_token="...", meter_token="...")

    d = fc.authorize("/reports/q3", "GET", {"groups": ["analyst"]})
    if not d.allow:
        raise PermissionError(d.reason)

    fc.meter(tenant="acme", metric="tokens", quantity=1500)

Verify the signed things Fortress sends you, so you can trust them (reject if False):

    from fortress_client import verify_webhook, verify_attestation
    verify_webhook(request.body, request.headers.get("X-Fortress-Signature"), WEBHOOK_KEY)
    verify_attestation(json.loads(open("attestation.json").read()), EVIDENCE_KEY)

The verifiers reproduce the server's HMAC exactly (see fortress/webhooks.py and fortress/attest.py), so a genuine
signature passes and any tamper fails.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from dataclasses import dataclass

__version__ = "0.1.0"

_EDGE_PREFIX = "/.fortress"
_NONEDGE_PREFIX = "/security"


class FortressError(Exception):
    """A request to the gateway failed (network, HTTP status, or bad response)."""


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    shadow: bool


class FortressClient:
    """Thin client for the Fortress platform endpoints. `edge=True` uses the `/.fortress` path prefix (gateway /
    edge mode); pass `edge=False` for the non-edge `/security` prefix."""

    def __init__(self, base_url, authz_token=None, meter_token=None, edge=True, timeout=5.0):
        self.base = base_url.rstrip("/")
        self.prefix = _EDGE_PREFIX if edge else _NONEDGE_PREFIX
        self.authz_token = authz_token
        self.meter_token = meter_token
        self.timeout = timeout

    def _post(self, path, token, payload):
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base + path, data=data, method="POST",
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + (token or ""),
                     "User-Agent": "fortress-sdk/" + __version__})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:   # nosec B310 - operator-supplied gateway URL
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            body = (e.read() or b"")[:200].decode("latin1", "replace")
            raise FortressError("POST %s -> HTTP %s: %s" % (path, e.code, body)) from None
        except (urllib.error.URLError, ValueError, TimeoutError) as e:
            raise FortressError("POST %s -> %s" % (path, e)) from None

    def authorize(self, resource, action="GET", subject=None):
        """Ask the PDP whether `subject` may take `action` on `resource`. Returns a Decision."""
        if not self.authz_token:
            raise FortressError("authz_token not configured")
        r = self._post(self.prefix + "/authz", self.authz_token,
                       {"resource": resource, "action": action, "subject": subject or {}})
        return Decision(bool(r.get("allow")), str(r.get("reason", "")), bool(r.get("shadow")))

    def meter(self, tenant, metric, quantity=1):
        """Report `quantity` units of `metric` for `tenant`. Returns the server's JSON (incl. daily_total)."""
        if not self.meter_token:
            raise FortressError("meter_token not configured")
        return self._post(self.prefix + "/meter", self.meter_token,
                          {"tenant": tenant, "metric": metric, "quantity": quantity})


def _hexmac(key, body):
    return hmac.new(key.encode("utf-8") if isinstance(key, str) else key, body, hashlib.sha256).hexdigest()


def verify_webhook(body, signature_header, key):
    """True iff the `X-Fortress-Signature` header ("sha256=<hex>") matches `body` under `key` (constant-time)."""
    if not signature_header or not str(signature_header).startswith("sha256="):
        return False
    b = body if isinstance(body, bytes) else str(body).encode("utf-8")
    return hmac.compare_digest(str(signature_header), "sha256=" + _hexmac(key, b))


def verify_attestation(doc, key):
    """True iff a compliance attestation's signature verifies over every field except the signature block."""
    if not isinstance(doc, dict):
        return False
    sig = doc.get("signature") or {}
    if not sig.get("signed") or not sig.get("mac"):
        return False
    body = json.dumps({k: v for k, v in doc.items() if k != "signature"},
                      sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.compare_digest(str(sig["mac"]), _hexmac(key, body))
