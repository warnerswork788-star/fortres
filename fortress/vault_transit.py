"""Optional HashiCorp Vault Transit signer.

A KMS-style alternative to the PKCS#11/HSM signer (fortress/hsm.py): the HMAC-SHA256 is computed by Vault's
transit secrets engine, so the signing key never leaves Vault. Fortress sends the bytes over Vault's HTTP API and
gets back a versioned MAC (`vault:vN:...`); verification goes back to Vault too.

OFF by default. Uses httpx (already a core dep) -- no extra package. NOT on the per-request hot path (a Vault
round-trip per request would be far too slow); it is for low-frequency, high-value signing (release/config/audit
artifacts). Config (fortress.config): VAULT_ADDR, VAULT_TOKEN (secret), VAULT_TRANSIT_MOUNT, VAULT_TRANSIT_KEY,
VAULT_TIMEOUT. See docs/VAULT.md.
"""
from __future__ import annotations

import base64

import httpx

from .config import (VAULT_ADDR, VAULT_TIMEOUT, VAULT_TOKEN, VAULT_TRANSIT_KEY, VAULT_TRANSIT_MOUNT, log)

_ALG = "sha2-256"


def configured() -> bool:
    """True when a Vault address, token and transit key are all configured."""
    return bool(VAULT_ADDR and VAULT_TOKEN and VAULT_TRANSIT_KEY)


def _url(verb: str) -> str:
    return "%s/v1/%s/%s/%s" % (VAULT_ADDR.rstrip("/"), VAULT_TRANSIT_MOUNT.strip("/"), verb, VAULT_TRANSIT_KEY)


def _post(verb: str, payload: dict) -> dict:
    # trust_env=False so no proxy/CA env can redirect Vault calls; follow_redirects=False (a redirect off the
    # configured address would be an attempt to exfiltrate the signing request).
    with httpx.Client(timeout=VAULT_TIMEOUT, trust_env=False, follow_redirects=False) as c:
        r = c.post(_url(verb), headers={"X-Vault-Token": VAULT_TOKEN}, json=payload)
        r.raise_for_status()
        return r.json()["data"]


def available() -> bool:
    """A real readiness probe: Vault is reachable, the token is valid and the key signs."""
    if not configured():
        return False
    try:
        sign(b"\x00readyz")
        return True
    except Exception:                       # noqa: BLE001 - any failure -> signer unavailable
        return False


def sign(data: bytes) -> str:
    """HMAC-SHA256 of `data`, computed inside Vault. Returns Vault's versioned MAC string (`vault:vN:...`).
    Raises if the signer is not usable -- callers choose Vault explicitly, so no silent fallback."""
    if not configured():
        raise RuntimeError("Vault Transit signer not configured (set VAULT_ADDR, VAULT_TOKEN, VAULT_TRANSIT_KEY)")
    b64 = base64.b64encode(data).decode("ascii")
    return _post("hmac", {"input": b64, "algorithm": _ALG})["hmac"]


def verify(data: bytes, mac: str) -> bool:
    """Ask Vault whether `mac` is its HMAC over `data`. Returns False on any error or a malformed MAC."""
    if not configured() or not isinstance(mac, str) or not mac.startswith("vault:"):
        return False
    try:
        b64 = base64.b64encode(data).decode("ascii")
        return bool(_post("verify", {"input": b64, "hmac": mac, "algorithm": _ALG}).get("valid"))
    except Exception as e:                  # noqa: BLE001
        log.warning("vault_transit: verify failed (%s)", e)
        return False


def wanted() -> bool:
    """True when the operator pointed Fortress at a Vault (whether or not it is usable right now)."""
    return bool(VAULT_ADDR)


def status() -> str:
    """selfcheck signal: 'off' (not configured), 'vault' (reachable, key signs), or 'degraded' (VAULT_ADDR set but
    the token/key is missing or Vault is unreachable). Each call is a fresh request, so it recovers by itself."""
    if not wanted():
        return "off"
    return "vault" if available() else "degraded"
