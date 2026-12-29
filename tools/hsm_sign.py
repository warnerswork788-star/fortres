"""Sign / verify a file with Fortress's optional PKCS#11 (HSM) signer -- the key never leaves the token.

Setup the token first (SoftHSM example in docs/HSM.md), then:
    export PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so PKCS11_TOKEN_LABEL=fortress PKCS11_PIN=1234
    python -m tools.hsm_sign sign   release.tar.gz           # prints the hex HMAC-SHA256 from the token
    python -m tools.hsm_sign verify release.tar.gz <hexsig>  # exit 0 if the token confirms the signature

Exit codes: 0 ok; 2 bad usage; 3 signer unavailable; 4 verification failed.
"""
import sys

from fortress import hsm


def main(argv):
    if len(argv) < 2 or argv[0] not in ("sign", "verify"):
        print(__doc__)
        return 2
    if not hsm.configured():
        print("HSM signer not configured: set PKCS11_MODULE and PKCS11_TOKEN_LABEL (see docs/HSM.md)")
        return 3
    if not hsm.available():
        print("HSM signer unavailable: token %r not openable or key %r missing"
              % (__import__("fortress.config", fromlist=["PKCS11_TOKEN_LABEL"]).PKCS11_TOKEN_LABEL,
                 __import__("fortress.config", fromlist=["PKCS11_KEY_LABEL"]).PKCS11_KEY_LABEL))
        return 3
    data = open(argv[1], "rb").read()
    if argv[0] == "sign":
        print(hsm.sign(data).hex())
        return 0
    if len(argv) < 3:
        print("verify needs a hex signature argument")
        return 2
    ok = hsm.verify(data, bytes.fromhex(argv[2]))
    print("OK" if ok else "FAILED")
    return 0 if ok else 4


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
