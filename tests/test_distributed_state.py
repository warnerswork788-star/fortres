"""Distributed-state bounded-staleness / split-brain guarantees (roadmap Track 3).

These lock the convergence and failure semantics the design promises: a CAE revocation is key-rotation-safe and
bounded by its TTL, fails OPEN only on a store blip (the gate's own fail-closed path is the backstop), and the
tenant-config epoch fence refuses a rollback (a replayed older bundle) and a tampered signature.
"""
import asyncio
import json
import os
import subprocess  # noqa: S404 - fixed-arg, in-repo snippets
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import cae, stores, tenancy   # noqa: E402


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


# --------------------------------------------------------------------------- CAE revocation bounded staleness
def test_revocation_is_email_case_insensitive():
    _run(cae.revoke("Alice@Example.COM", 60))
    assert _run(cae.is_revoked("alice@example.com")) is True      # IdP SCIM casing vs cookie-lowercased email
    assert _run(cae.is_revoked("ALICE@EXAMPLE.COM")) is True
    assert _run(cae.is_revoked("mallory@example.com")) is False


def test_revocation_is_bounded_by_ttl():
    subj = "ttl-%d@example.com" % os.getpid()
    _run(cae.revoke(subj, 1))
    assert _run(cae.is_revoked(subj)) is True
    time.sleep(1.3)
    assert _run(cae.is_revoked(subj)) is False                    # staleness window == the revocation ttl


def test_is_revoked_fails_open_on_store_blip(monkeypatch):
    """A store outage must not flip revocation to a hard deny of everyone here (the gate's own fail-closed 503
    path handles the outage); is_revoked returns False so the normal session/MFA gates still decide."""
    subj = "blip@example.com"
    _run(cae.revoke(subj, 60))
    assert _run(cae.is_revoked(subj)) is True

    async def _down(*a, **k):
        raise stores.StoreDown("redis blip")
    monkeypatch.setattr(stores.store, "exists", _down)
    assert _run(cae.is_revoked(subj)) is False                    # fail-open, documented


def test_revocation_survives_key_rotation(tmp_path):
    """The v31 bug: a revocation written under the primary SERVER_SECRET was looked up under the primary only, so
    rotating the secret silently un-revoked everyone. Revocation must still match under a RETIRED key. Driven as
    two processes sharing one SQLite store: proc A (secret OLD) revokes; proc B (secret NEW, OLD retired) checks."""
    store_path = str(tmp_path / "shared.db")
    base = {k: os.environ.get(k, "") for k in ("PATH", "HOME")}
    old, new = "rotate-old-secret-0123456789abcdefMMMM", "rotate-new-secret-0123456789abcdefNNNN"
    revoke_src = ("import asyncio, os, sys; sys.path.insert(0, %r)\n"
                  "from fortress import cae\n"
                  "asyncio.new_event_loop().run_until_complete(cae.revoke('carol@example.com', 300))\n"
                  "print('revoked')") % ROOT
    check_src = ("import asyncio, os, sys; sys.path.insert(0, %r)\n"
                 "from fortress import cae\n"
                 "r = asyncio.new_event_loop().run_until_complete(cae.is_revoked('carol@example.com'))\n"
                 "print('revoked=' + str(r)); sys.exit(0 if r else 1)") % ROOT
    env_a = dict(base, SERVER_SECRET=old, ALLOWED_HOSTS="*", STORE="sqlite", STORE_PATH=store_path)
    env_b = dict(base, SERVER_SECRET=new, SERVER_SECRET_OLD=old, ALLOWED_HOSTS="*", STORE="sqlite", STORE_PATH=store_path)
    a = subprocess.run([sys.executable, "-c", revoke_src], env=env_a, capture_output=True, text=True, timeout=60)
    assert a.returncode == 0, a.stdout + a.stderr
    b = subprocess.run([sys.executable, "-c", check_src], env=env_b, capture_output=True, text=True, timeout=60)
    assert b.returncode == 0, "rotation un-revoked the subject:\n" + b.stdout + b.stderr


# --------------------------------------------------------------------------- tenant config epoch fence
def _bundle(monkeypatch, tmp_path, key="cfg-signing-key-0123456789abcdef"):
    """Point tenancy at a temp epoch file and a signing key so the epoch fence can be exercised in-process."""
    monkeypatch.setattr(tenancy, "CONFIG_SIGNING_KEY", key)
    monkeypatch.setattr(tenancy, "TENANTS_FILE", str(tmp_path / "tenants.json"))
    tenants = [{"id": "t1", "hostnames": ["t1.example.com"], "upstream_url": "http://127.0.0.1:9",
                "secret": "t1-secret-0123456789abcdef0123456789"}]

    def signed(epoch, tns=tenants, sig=None):
        return json.dumps({"epoch": epoch, "tenants": tns, "sig": sig or tenancy._bundle_sig(epoch, tns)})
    return signed


def test_epoch_fence_refuses_rollback(monkeypatch, tmp_path):
    signed = _bundle(monkeypatch, tmp_path)
    assert tenancy._bundle_tenants(signed(5))                      # applies epoch 5
    assert tenancy._epoch_highwater() == 5
    assert tenancy._bundle_tenants(signed(6))                      # forward is fine
    assert tenancy._epoch_highwater() == 6
    with pytest.raises(ValueError, match="older than the last applied"):
        tenancy._bundle_tenants(signed(5))                         # replayed older bundle refused
    with pytest.raises(ValueError, match="older than the last applied"):
        tenancy._bundle_tenants(signed(1))
    assert tenancy._epoch_highwater() == 6                         # highwater never regressed


def test_epoch_bundle_rejects_tampered_signature(monkeypatch, tmp_path):
    signed = _bundle(monkeypatch, tmp_path)
    with pytest.raises(ValueError, match="signature is invalid"):
        tenancy._bundle_tenants(signed(9, sig="00" * 32))
    # a tenant swapped in after signing (epoch kept) must not verify
    doc = json.loads(signed(9))
    doc["tenants"][0]["upstream_url"] = "http://evil.example"
    with pytest.raises(ValueError, match="signature is invalid"):
        tenancy._bundle_tenants(json.dumps(doc))
