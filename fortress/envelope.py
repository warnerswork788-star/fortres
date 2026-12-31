"""Fortress: hybrid envelope encryption (AES-256-GCM data + RSA-4096-OAEP key-wrap).

Strength comes from key size and a correct construction, not from "layering": AES-256 (2**256 keyspace) locks the
data, RSA-OAEP (SHA-256) wraps the one-time data key. Fortress normally holds ONLY the public key and can encrypt
but not decrypt -- the RSA private key stays offline (or in a KMS/HSM), so a stolen host yields ciphertext only.
Everything here is the audited `cryptography` library; no cryptography is hand-rolled.

Blob format (all bytes base64url, no padding), JSON-serialisable:
    {"v":1, "alg":"RSA-OAEP-256+A256GCM", "wk":<rsa-wrapped 32-byte key>, "iv":<12 bytes>, "ct":<ciphertext||tag>}
"""
from __future__ import annotations

import base64
import json
import os

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _OK = True
except ImportError:                 # pragma: no cover - cryptography is a base dependency
    _OK = False

ALG = "RSA-OAEP-256+A256GCM"
MIN_RSA_BITS = 3072                 # 3072 ~ 128-bit security; 4096 recommended. Smaller keys are refused.


class EnvelopeError(Exception):
    pass


def available():
    return _OK


def _b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64d(s):
    s = s.encode("ascii") if isinstance(s, str) else s
    return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def load_public_key(pem):
    if not _OK:
        raise EnvelopeError("cryptography not available")
    k = serialization.load_pem_public_key(pem.encode() if isinstance(pem, str) else pem)
    if not isinstance(k, rsa.RSAPublicKey):
        raise EnvelopeError("public key is not RSA")
    if k.key_size < MIN_RSA_BITS:
        raise EnvelopeError("RSA key too small (%d bits; need >= %d)" % (k.key_size, MIN_RSA_BITS))
    return k


def load_private_key(pem, password=None):
    if not _OK:
        raise EnvelopeError("cryptography not available")
    pw = password.encode() if isinstance(password, str) else password
    k = serialization.load_pem_private_key(pem.encode() if isinstance(pem, str) else pem, password=pw)
    if not isinstance(k, rsa.RSAPrivateKey):
        raise EnvelopeError("private key is not RSA")
    return k


def seal(plaintext, public_key):
    """Encrypt bytes to a dict only the RSA private-key holder can open. `public_key` is a PEM (str/bytes) or an
    already-loaded RSA public key."""
    if not _OK:
        raise EnvelopeError("cryptography not available")
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    pub = public_key if isinstance(public_key, rsa.RSAPublicKey) else load_public_key(public_key)
    data_key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    ct = AESGCM(data_key).encrypt(iv, plaintext, None)        # ciphertext || 16-byte GCM tag
    wrapped = pub.encrypt(data_key, _oaep())
    return {"v": 1, "alg": ALG, "wk": _b64e(wrapped), "iv": _b64e(iv), "ct": _b64e(ct)}


def open_(blob, private_key):
    """Decrypt a seal() blob with the RSA private key. Raises EnvelopeError on any tamper/format/auth failure."""
    if not _OK:
        raise EnvelopeError("cryptography not available")
    try:
        if blob.get("alg") != ALG or int(blob.get("v", 0)) != 1:
            raise EnvelopeError("unsupported envelope: %r" % blob.get("alg"))
        priv = private_key if isinstance(private_key, rsa.RSAPrivateKey) else load_private_key(private_key)
        data_key = priv.decrypt(_b64d(blob["wk"]), _oaep())
        return AESGCM(data_key).decrypt(_b64d(blob["iv"]), _b64d(blob["ct"]), None)
    except EnvelopeError:
        raise
    except Exception as e:                                    # noqa: BLE001 - never leak which step failed
        raise EnvelopeError("decryption failed") from e


def seal_json(obj, public_key):
    return seal(json.dumps(obj, separators=(",", ":")).encode("utf-8"), public_key)


def open_json(blob, private_key):
    return json.loads(open_(blob, private_key))


def generate_keypair(bits=4096, password=None):
    """Generate an RSA keypair (PEM public, PEM private). For operators setting up the offline key; NOT used at
    runtime. 4096-bit by default."""
    if not _OK:
        raise EnvelopeError("cryptography not available")
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    enc = serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return pub.decode(), priv.decode()
