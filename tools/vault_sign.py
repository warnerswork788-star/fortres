"""Sign / verify a file with Fortress's optional Vault Transit signer -- the key never leaves Vault.

    export VAULT_ADDR=https://vault.example:8200 VAULT_TOKEN=... VAULT_TRANSIT_KEY=fortress-sign
    python -m tools.vault_sign sign   release.tar.gz            # prints Vault's versioned MAC (vault:v1:...)
    python -m tools.vault_sign verify release.tar.gz vault:v1:.. # exit 0 if Vault confirms the MAC

Exit codes: 0 ok; 2 bad usage; 3 signer unavailable; 4 verification failed.
"""
import sys

from fortress import vault_transit as vault


def main(argv):
    if len(argv) < 2 or argv[0] not in ("sign", "verify"):
        print(__doc__)
        return 2
    if not vault.configured():
        print("Vault signer not configured: set VAULT_ADDR, VAULT_TOKEN, VAULT_TRANSIT_KEY (see docs/VAULT.md)")
        return 3
    if not vault.available():
        print("Vault signer unavailable: address unreachable, token invalid, or key missing")
        return 3
    data = open(argv[1], "rb").read()
    if argv[0] == "sign":
        print(vault.sign(data))
        return 0
    if len(argv) < 3:
        print("verify needs a MAC argument (vault:vN:...)")
        return 2
    ok = vault.verify(data, argv[2])
    print("OK" if ok else "FAILED")
    return 0 if ok else 4


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
