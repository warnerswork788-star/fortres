"""Runtime compliance attestation: a signed snapshot of what this deployment ACTUALLY enforces.

The evidence bundle (``tools/evidence_bundle.py``) attests to the CODE and its supply chain at build time. This
attests to the RUNNING deployment -- the artifact an auditor asks for to show that controls were in force:

  * **controls** -- which security controls this process has enabled (SSO, MFA, per-route authorization, the PDP,
    agent governance, the audit chain, egress allowlisting, mTLS to the backend, log redaction, SIEM, tenant
    isolation, ...);
  * **audit** -- whether the tamper-evident hash chain(s) verify, how many records they hold, a breakdown by
    event type, and the period covered;

The whole document is signed with HMAC-SHA256 (``EVIDENCE_SIGNING_KEY`` if set, else ``SERVER_SECRET``), so a
changed control flag or a forged activity summary is caught by :func:`verify`. Standard library only.
"""
from __future__ import annotations

import glob
import hashlib
import hmac
import json
import os
import time

from . import audit
from .config import (AGENTS, AGENT_PASSPORT, AUDIT_LOG, AUTHZ_TOKEN, EGRESS_ALLOW, LOG_REDACT, MULTI_TENANT,
                     OIDC, OTEL, POLICY, SECRET, SHADOW_MODE, SIEM, TOTP_PATHS, UPSTREAM_CLIENT_CERT, WEBAUTHN)

SCHEMA = "fortress-compliance-attestation/1"


def _key():
    env = os.getenv("EVIDENCE_SIGNING_KEY")
    if env:
        return env.encode()
    return SECRET if isinstance(SECRET, bytes) else (SECRET or "").encode()   # config.SECRET is already bytes


def _canon(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


def controls():
    """Compliance-relevant controls and whether each is enforced in this process's configuration."""
    return {
        "sso_oidc": bool(OIDC),
        "mfa_totp": bool(TOTP_PATHS),
        "mfa_webauthn": bool(WEBAUTHN),
        "authz_policy_ztna": bool(POLICY),
        "authz_pdp_api": bool(AUTHZ_TOKEN),
        "agent_governance": bool(AGENTS or AGENT_PASSPORT),
        "audit_hash_chain": audit.AUDIT.enabled,
        "egress_allowlist": bool(EGRESS_ALLOW),
        "egress_metadata_block": True,                  # the link-local / metadata block is always on
        "mtls_to_backend": bool(UPSTREAM_CLIENT_CERT),
        "log_redaction": bool(LOG_REDACT),
        "siem_export": bool(SIEM),
        "tracing": bool(OTEL),
        "multi_tenant_isolation": bool(MULTI_TENANT),
        "shadow_mode": bool(SHADOW_MODE),               # audit-only -- decisions logged, NOT enforced
    }


def _audit_files():
    return sorted(glob.glob(AUDIT_LOG + "*")) if AUDIT_LOG else []


def _summarize(path):
    """(records, by_type, first_ts, last_ts) read tolerantly -- counts/period only, not chain verification."""
    by_type, n, first, last = {}, 0, None, None
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                n += 1
                t = (rec.get("event") or {}).get("type") or "?"
                by_type[t] = by_type.get(t, 0) + 1
                ts = rec.get("ts")
                if isinstance(ts, (int, float)):
                    first = ts if first is None else min(first, ts)
                    last = ts if last is None else max(last, ts)
    except OSError:
        pass
    return n, by_type, first, last


def audit_status(paths=None):
    """Verify each audit chain file and summarise it. chain_intact is True only if EVERY file verifies."""
    paths = paths if paths is not None else _audit_files()
    files, total, by_type, intact, first, last = [], 0, {}, True, None, None
    for p in paths:
        ok, count, problem = audit.verify_file(p)
        n, bt, f, lst = _summarize(p)
        intact = intact and bool(ok)
        total += n
        for k, v in bt.items():
            by_type[k] = by_type.get(k, 0) + v
        if f is not None:
            first = f if first is None else min(first, f)
        if lst is not None:
            last = lst if last is None else max(last, lst)
        files.append({"path": os.path.basename(p), "chain_intact": bool(ok), "records": count, "problem": problem})
    return {"enabled": bool(paths), "chain_intact": intact if paths else None, "files": files,
            "events_total": total, "events_by_type": dict(sorted(by_type.items())),
            "period": {"first_ts": first, "last_ts": last}}


def build(now=None, audit_paths=None):
    """Assemble and sign the attestation. Signature covers every field except the signature block itself."""
    body = {"schema": SCHEMA, "generated_at": int(now if now is not None else time.time()),
            "controls": controls(), "audit": audit_status(audit_paths)}
    k = _key()
    if k:
        body["signature"] = {"signed": True, "alg": "HMAC-SHA256",
                             "mac": hmac.new(k, _canon(body), hashlib.sha256).hexdigest()}
    else:
        body["signature"] = {"signed": False}
    return body


def verify(att):
    """(ok, reason): recompute the signature over everything but the signature block."""
    if not isinstance(att, dict):
        return False, "not an object"
    sig = att.get("signature") or {}
    if not sig.get("signed"):
        return False, "unsigned"
    k = _key()
    if not k:
        return False, "no signing key configured to verify against"
    if not sig.get("mac"):
        return False, "no mac"
    body = {x: y for x, y in att.items() if x != "signature"}
    return hmac.compare_digest(str(sig["mac"]), hmac.new(k, _canon(body), hashlib.sha256).hexdigest()), ""
