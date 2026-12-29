# FIPS mode

`FIPS_MODE=1` runs Fortress using only **FIPS-approved algorithms**. It is two things working together:

1. **The validated module is your platform's**, not Fortress's. Deploy on a Python built against **OpenSSL 3 with
   the FIPS provider enabled** (RHEL/UBI FIPS images, or a FIPS-configured OpenSSL). That provider is the
   140-3-validated boundary; it makes `hashlib`/`hmac`/TLS use the validated implementations and rejects
   non-approved algorithms at the library level. Fortress cannot *become* a validated module by itself.
2. **`FIPS_MODE` makes Fortress avoid the one non-approved primitive it would otherwise use.** The HIBP
   breached-password range API is defined over **bare SHA-1 of the password** (a security use a FIPS provider
   forbids), so under `FIPS_MODE` that call is **skipped** — the offline common-password list still rejects weak
   choices. Everything else Fortress uses is already approved:
   - session / CSRF / config / audit signing: **HMAC-SHA-256**,
   - TOTP: **HMAC-SHA-1** — an *approved* MAC (SP 800-107), distinct from bare SHA-1,
   - OIDC id_token verification: **asymmetric only** (RS/ES/PS with SHA-2) — the alg pin already excludes HS*/none,
   - JA4H fingerprints: SHA-256 (not security-critical, still approved).

`selfcheck` reports `fips`. **Honest scope:** this flag enforces approved-algorithm *use within Fortress* and
documents the deployment; the actual **FIPS 140-3 validation/certification is external** (it is a property of the
OpenSSL module + a lab, not of this code). Running `FIPS_MODE=1` on a non-FIPS OpenSSL does not make the
deployment compliant — it only keeps Fortress from reaching for SHA-1.
