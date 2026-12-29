# PKCS#11 / HSM-backed signing (optional)

Fortress normally signs sessions, CSRF tokens, config bundles and the audit chain with HMAC-SHA256 keys held in
the process keyring. Where policy requires signing **keys never to exist in application memory**, the optional
`fortress/hsm.py` signer computes the HMAC **inside a PKCS#11 token** — SoftHSM for testing, a hardware HSM or a
Cloud-KMS PKCS#11 bridge in production. Fortress sends the bytes and gets back a signature; it never sees the key.

**Optional and off by default.** The `python-pkcs11` binding is not in the core install (`requirements-hsm.txt`).
It is **not** used on the per-request hot path — a token round-trip per request would be far too slow. It is for
**low-frequency, high-value** signing: release artifacts, signed config bundles, audit anchors.

## Configure
| env | meaning |
|-----|---------|
| `PKCS11_MODULE` | path to the provider `.so` (e.g. `/usr/lib/softhsm/libsofthsm2.so`, or your HSM's module) |
| `PKCS11_TOKEN_LABEL` | the token to open |
| `PKCS11_KEY_LABEL` | the signing key's label (default `fortress-sign`) |
| `PKCS11_PIN` | the user PIN — a secret, sourced like the other secrets (env/file/Vault) |

`selfcheck` reports `hsm: pkcs11` when the token is reachable and holds the key, else `hsm: off`.

## Provision a SoftHSM token (testing)
```
pip install -r requirements-hsm.txt
export SOFTHSM2_CONF=~/softhsm2.conf
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' ~/softhsm-tokens > $SOFTHSM2_CONF
mkdir -p ~/softhsm-tokens
softhsm2-util --init-token --slot 0 --label fortress --so-pin 3537 --pin 1234
# import or generate a GENERIC_SECRET HMAC key labelled fortress-sign (see tools/hsm_sign.py / python-pkcs11)
export PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so PKCS11_TOKEN_LABEL=fortress PKCS11_PIN=1234
python -m tools.hsm_sign sign   release.tar.gz
python -m tools.hsm_sign verify release.tar.gz <hexsig>
```

**Honest scope:** this gives you an HSM-held signing key with a SoftHSM-verified code path (the token's output is
byte-identical to HMAC-SHA256 under that key). A real **hardware** HSM and its FIPS 140-3 validation are the
operator's to provide; the module speaks PKCS#11 to whatever provider you point it at.
