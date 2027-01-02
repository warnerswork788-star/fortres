"""Workload PKI (fortress/workload_ca.py): bootstrap a CA, issue a short-lived SPIFFE leaf, verify it chains +
is in-window + carries the identity; reject cross-CA, expired, not-yet-valid, and non-spiffe inputs."""
import datetime as dt
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress import workload_ca as CA   # noqa: E402

pytest.importorskip("cryptography")      # optional dep; skip where it isn't installed (e.g. the lean coverage job)

SPIFFE = "spiffe://acme/ns/prod/sa/api"


def test_issue_verify_and_identity():
    ca_cert, ca_key = CA.self_signed_ca()
    leaf, key = CA.issue(SPIFFE, ca_cert, ca_key, ttl_seconds=3600)
    assert CA.verify(leaf, ca_cert) == (True, "")
    assert CA.spiffe_id_of(leaf) == SPIFFE
    assert b"BEGIN PRIVATE KEY" in key and b"BEGIN CERTIFICATE" in leaf


def test_cross_ca_is_rejected():
    ca_cert, ca_key = CA.self_signed_ca()
    other_cert, _ = CA.self_signed_ca()
    leaf, _ = CA.issue(SPIFFE, ca_cert, ca_key)
    ok, why = CA.verify(leaf, other_cert)
    assert ok is False and "chain" in why


def test_expiry_and_not_yet_valid():
    ca_cert, ca_key = CA.self_signed_ca()
    leaf, _ = CA.issue(SPIFFE, ca_cert, ca_key, ttl_seconds=60)
    future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2)
    assert CA.verify(leaf, ca_cert, now=future) == (False, "expired")
    past = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)
    assert CA.verify(leaf, ca_cert, now=past)[0] is False


def test_rejects_non_spiffe_identity():
    ca_cert, ca_key = CA.self_signed_ca()
    for bad in ("https://acme/api", "acme/api", "", "x" * 3000):
        with pytest.raises(CA.CAError):
            CA.issue(bad, ca_cert, ca_key)


def test_rejects_bad_ca_material():
    with pytest.raises(CA.CAError):
        CA.issue(SPIFFE, b"not a cert", b"not a key")


def test_ttl_is_bounded():
    ca_cert, ca_key = CA.self_signed_ca()
    leaf, _ = CA.issue(SPIFFE, ca_cert, ca_key, ttl_seconds=10 ** 9)   # clamped to <= 90d
    from cryptography import x509
    c = x509.load_pem_x509_certificate(leaf)
    span = c.not_valid_after_utc - c.not_valid_before_utc
    assert span <= dt.timedelta(days=90, seconds=120)
