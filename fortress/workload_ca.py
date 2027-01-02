"""Fortress: workload identity / internal PKI (SPIFFE-style).

Extends zero-trust from *users* to *workloads*: a small internal CA that issues **short-lived** mTLS leaf
certificates carrying a SPIFFE-style identity URI in the SAN (e.g. ``spiffe://acme/ns/prod/sa/api``). Services
present these to each other; short TTLs mean a leaked cert expires fast and rotation is automatic.

Built on the ``cryptography`` library already in the tree (EC/P-256 keys -- fast to mint, fine for minutes-long
certs). Pure and fully testable in-process: bootstrap a CA, issue a leaf, verify it chains + is in-window + has
the expected identity. This is the issuance/verification core; a delivery transport (an issuance API, SVID
rotation) is the next increment.
"""
from __future__ import annotations

import datetime as _dt


class CAError(Exception):
    pass


# cryptography is an OPTIONAL dependency in this project (shared with webauthn/envelope). Import it lazily so the
# module still loads in a lean environment (e.g. the coverage job); every public function checks availability.
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    _PEM = serialization.Encoding.PEM
    _P8 = serialization.PrivateFormat.PKCS8
    _NOENC = serialization.NoEncryption()
    _HAVE_CRYPTO = True
except ImportError:
    _HAVE_CRYPTO = False


def available():
    return _HAVE_CRYPTO


def _require():
    if not _HAVE_CRYPTO:
        raise CAError("the workload CA requires the optional 'cryptography' package")


def _key_pem(key):
    return key.private_bytes(_PEM, _P8, _NOENC)


def _utcnow():
    return _dt.datetime.now(_dt.timezone.utc)


def self_signed_ca(common_name="Fortress Workload CA", days=3650):
    """Bootstrap an EC self-signed CA. Returns (ca_cert_pem, ca_key_pem). Keep the key offline/in an HSM in prod."""
    _require()
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = _utcnow()
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=1))
            .not_valid_after(now + _dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False),
                           critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(_PEM), _key_pem(key)


def issue(spiffe_id, ca_cert_pem, ca_key_pem, ttl_seconds=3600):
    """Issue a short-lived leaf cert for `spiffe_id`, signed by the CA. Returns (cert_pem, key_pem)."""
    _require()
    if not isinstance(spiffe_id, str) or not spiffe_id.startswith("spiffe://") or len(spiffe_id) > 2048:
        raise CAError("spiffe_id must be a spiffe:// URI")
    try:
        ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
        ca_key = serialization.load_pem_private_key(ca_key_pem, password=None)
    except (ValueError, TypeError) as e:
        raise CAError("bad CA material: %s" % e) from None
    ttl = max(60, min(int(ttl_seconds), 90 * 86400))
    key = ec.generate_private_key(ec.SECP256R1())
    now = _utcnow()
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([]))                 # identity lives in the SAN, not the subject (SPIFFE)
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(seconds=30))
            .not_valid_after(now + _dt.timedelta(seconds=ttl))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]),
                           critical=False)
            .sign(ca_key, hashes.SHA256()))
    return cert.public_bytes(_PEM), _key_pem(key)


def spiffe_id_of(cert_pem):
    """The SPIFFE URI in a leaf's SAN, or None."""
    if not _HAVE_CRYPTO:
        return None
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for uri in san.get_values_for_type(x509.UniformResourceIdentifier):
            if uri.startswith("spiffe://"):
                return uri
    except (ValueError, x509.ExtensionNotFound):
        pass
    return None


def verify(cert_pem, ca_cert_pem, now=None):
    """(ok, reason): leaf is signed by the CA (EC) and within its validity window. `now` overridable for tests."""
    if not _HAVE_CRYPTO:
        return False, "cryptography not installed"
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
    except (ValueError, TypeError) as e:
        return False, "parse error: %s" % type(e).__name__
    now = now or _utcnow()
    nvb, nva = cert.not_valid_before_utc, cert.not_valid_after_utc
    if now < nvb:
        return False, "not yet valid"
    if now > nva:
        return False, "expired"
    try:
        ca_cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                    ec.ECDSA(cert.signature_hash_algorithm))
    except Exception:   # noqa: BLE001 - any verify failure is a rejection
        return False, "signature does not chain to the CA"
    return True, ""
