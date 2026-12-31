"""Hybrid envelope encryption (AES-256-GCM + RSA-OAEP). Correctness and the properties that make it 'strong':
only the private-key holder can open it, any tamper is rejected (GCM auth), and weak RSA keys are refused."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import envelope as E   # noqa: E402

pytestmark = pytest.mark.skipif(not E.available(), reason="cryptography not installed")

PUB, PRIV = (E.generate_keypair(bits=3072) if E.available() else ("", ""))      # fast key for the suite


def test_round_trip_bytes_and_json():
    blob = E.seal(b"launch codes", PUB)
    assert E.open_(blob, PRIV) == b"launch codes"
    obj = {"sub": "alice", "groups": ["admins"], "n": 7}
    assert E.open_json(E.seal_json(obj, PUB), PRIV) == obj


def test_ciphertext_is_opaque():
    import json
    blob = E.seal(b"top-secret-marker", PUB)
    assert "top-secret-marker" not in json.dumps(blob)
    assert blob["alg"] == E.ALG and blob["v"] == 1


def test_wrong_private_key_cannot_open():
    _pub2, priv2 = E.generate_keypair(bits=3072)
    blob = E.seal(b"x", PUB)
    with pytest.raises(E.EnvelopeError):
        E.open_(blob, priv2)


@pytest.mark.parametrize("field", ["ct", "iv", "wk"])
def test_tamper_is_rejected(field):
    blob = E.seal(b"authentic", PUB)
    raw = bytearray(E._b64d(blob[field]))
    raw[0] ^= 0x01
    blob[field] = E._b64e(bytes(raw))
    with pytest.raises(E.EnvelopeError):
        E.open_(blob, PRIV)


def test_unsupported_alg_or_version_refused():
    blob = E.seal(b"x", PUB)
    bad = dict(blob, alg="rot13")
    with pytest.raises(E.EnvelopeError):
        E.open_(bad, PRIV)
    bad = dict(blob, v=2)
    with pytest.raises(E.EnvelopeError):
        E.open_(bad, PRIV)


def test_weak_rsa_key_refused():
    weakpub, _ = E.generate_keypair(bits=2048)
    with pytest.raises(E.EnvelopeError):
        E.load_public_key(weakpub)


def test_prod_default_4096_works():
    pub, priv = E.generate_keypair()        # default 4096
    assert E.open_(E.seal(b"ok", pub), priv) == b"ok"


def test_evidence_seal_open_cli(tmp_path):
    """The evidence CLI can seal a bundle to a recipient public key and only the private-key holder can open it."""
    import json as _json

    from tools import evidence_bundle as EB
    pub, priv = E.generate_keypair(bits=3072)
    (tmp_path / "r.pub").write_text(pub)
    (tmp_path / "r.key").write_text(priv)
    src = tmp_path / "bundle.json"
    src.write_text(_json.dumps({"evidence": "secret-value", "n": 1}))
    assert EB.main(["seal", str(src), "--to", str(tmp_path / "r.pub"), "--out", str(tmp_path / "b.enc")]) == 0
    assert "secret-value" not in (tmp_path / "b.enc").read_text()      # opaque
    assert EB.main(["open", str(tmp_path / "b.enc"), "--key", str(tmp_path / "r.key"),
                    "--out", str(tmp_path / "b.dec")]) == 0
    assert _json.loads((tmp_path / "b.dec").read_text()) == {"evidence": "secret-value", "n": 1}
    # wrong key fails cleanly (exit 4, no traceback)
    _p2, priv2 = E.generate_keypair(bits=3072)
    (tmp_path / "w.key").write_text(priv2)
    assert EB.main(["open", str(tmp_path / "b.enc"), "--key", str(tmp_path / "w.key"),
                    "--out", str(tmp_path / "x")]) == 4
