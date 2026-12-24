#!/usr/bin/env python3
"""Coverage-guided fuzzing (atheris / libFuzzer) of Fortress's pure parsers and crypto helpers -- the functions
that touch attacker-controlled bytes without a socket. Complements fuzz_requests.py (whole-request path). Each
input is split into many fields and run through every parser; the asserts below are the security invariants that
must hold for ANY input. A crash = a violated invariant (a real bug), not just an exception.

    pip install atheris==3.1.0
    python fuzz/fuzz_parsers.py -max_total_time=600 CORPUS_DIR
"""
import os
import sys
import tempfile

import atheris

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.update(
    SERVER_SECRET="f" * 64, SERVER_SECRET_OLD="o" * 48, FORTRESS_DATA_DIR=tempfile.mkdtemp(),
    COOKIE_SECURE="false", STORE="memory", ALLOWED_HOSTS="127.0.0.1", LOG_LEVEL="CRITICAL",
    BIND_IP="true",
)

with atheris.instrument_imports(include=["fortress"]):
    from fortress import helpers as H
    from fortress import login as L
    from fortress import breach as B
    from fortress import totp as T
    from fortress import fingerprint as FP

CTYPES = ["application/x-www-form-urlencoded", "application/json", "multipart/form-data",
          "multipart/form-data; boundary=xYz", "text/plain", "application/vnd.api+json", ""]
METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "x", ""]


def _ctrl_free(s):
    return not any(ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f for c in s)


def one(data):
    fdp = atheris.FuzzedDataProvider(data)
    txt = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 200))
    body = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 300))
    ctype = CTYPES[fdp.ConsumeIntInRange(0, len(CTYPES) - 1)]
    query = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 80))
    ua = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 60))
    ipish = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 45))
    code = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 16))
    method = METHODS[fdp.ConsumeIntInRange(0, len(METHODS) - 1)]

    # --- canon: always absolute, never carries a literal traversal escape. (canon is a deliberate bounded 2x
    # decoder -- a proxy decodes once, the app once -- NOT a fixpoint, so it is intentionally not idempotent:
    # a literal %25 must survive; see test_gate.py canon("/a%252525") == "/a%25".) ---
    c = H.canon(txt)
    assert c.startswith("/") and "/../" not in c + "/" and not c.endswith("/.."), ("canon", txt, c)

    # --- session / MFA tokens: a value we did not sign must NEVER verify ---
    assert H.check_session(txt, ua, "1.2.3.4", None) is False, ("check_session forged", txt)
    assert H.mfa_ok(txt, "sid0123456789abcd") is False, ("mfa_ok forged", txt)
    # a signature we did NOT compute must not validate under the keyring
    assert H._h_valid(txt, "sess", ua, "x") is False or txt == H._h("sess", ua, "x"), ("_h_valid", txt)

    # --- forced_request / hostname / normalize_ip / cookie_value / suspicious: never crash, right types ---
    hdrs = {"sec-fetch-site": txt[:12], "origin": txt, "referer": ua, "host": ipish, "accept": txt[:20]}
    assert H.forced_request(hdrs) in (True, False)
    assert isinstance(H.hostname(txt), str)
    ni = H.normalize_ip(ipish)
    assert ni is None or isinstance(ni, str)
    assert H.cookie_value(txt, "__Host-zt_clearance") is None or isinstance(H.cookie_value(txt, "x"), (str, type(None)))
    assert H.suspicious(txt) in (True, False)

    # --- TOTP code matching: tolerant of any input, only ever None or a (idx, step) tuple ---
    m = T._match(code, 1_700_000_000.0)
    assert m is None or (isinstance(m, tuple) and len(m) == 2)

    # --- breach: extraction never crashes; weak_reason is None|str ---
    pws = B.passwords_in(body, ctype, query)
    assert isinstance(pws, list) and all(isinstance(x, str) for x in pws)
    wr = B.weak_reason(txt)
    assert wr is None or isinstance(wr, str)

    # --- login parsers: only ever raise MalformedLogin; account_name is None|str ---
    try:
        pairs = L._parse_pairs(body, ctype, query)
        assert isinstance(pairs, list)
        acct = L.account_name(body, ctype, query)
        assert acct is None or isinstance(acct, str)
    except L.MalformedLogin:
        pass

    # --- JA4H fingerprint: always well-formed AND header-safe (no control bytes can ride into the header) ---
    scope = {"method": method, "http_version": "1.1",
             "headers": [(b"user-agent", ua.encode("utf-8", "replace")),
                         (b"accept-language", body[:20]),
                         (b"cookie", query),
                         (b"referer", ipish.encode("utf-8", "replace"))]}
    fp = FP.ja4h(scope)
    assert fp.count("_") == 3 and all(fp.split("_")) and _ctrl_free(fp), ("ja4h", fp)


def main():
    atheris.Setup(sys.argv, one)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
