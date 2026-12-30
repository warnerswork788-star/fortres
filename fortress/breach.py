"""Fortress: breached-password screening (gateway mode). Part of the fortress package; see fortress_app.py.

On a request that SETS a password (sign-up, change-password) to a REGISTER_PATHS path, Fortress reads the
password field and refuses to forward the request when the password is known-breached or trivially weak. This
implements NIST SP 800-63B's guidance: screen prospective passwords against lists of known-compromised values
and reject a match, rather than imposing composition rules.

Two layers, cheapest first:
  1. A built-in list of the most common breached passwords and a minimum length -- no network, always on.
  2. Optionally the Have I Been Pwned range API (https://api.pwnedpasswords.com/range/<prefix>) via
     k-anonymity: only the first five hex characters of the password's SHA-1 are ever sent; HIBP returns the
     ~1000 matching suffixes and the check happens locally. The password itself never leaves the machine.

LOGIN is never screened here -- refusing a breached-but-real password at sign-in would lock out the legitimate
owner. This only gates passwords a visitor is choosing. When HIBP is unreachable, BREACH_FAIL_OPEN decides
whether the request is allowed (default, availability) or refused (strict).
"""
from __future__ import annotations
import hashlib
import logging

from .config import (BREACH_API, BREACH_FAIL_OPEN, BREACH_MIN_COUNT, BREACH_MIN_LENGTH, BREACH_TIMEOUT, FIPS_MODE,
                     PASSWORD_FIELDS, REGISTER_PATHS, log)
from .helpers import canon, canon_views
from .login import MalformedLogin, _parse_pairs
from .observability import METRICS, security_event

_PATHS = frozenset(canon(p) for p in REGISTER_PATHS)
_FIELDS = frozenset(f.lower() for f in PASSWORD_FIELDS)

# The most common passwords seen across public breach corpora (SecLists / HIBP top lists), lower-cased. Not
# exhaustive -- the HIBP range API covers the full corpus when enabled -- but this catches the worst offenders
# with zero network dependency, so a careless sign-up is refused even when HIBP is switched off or unreachable.
_COMMON = frozenset("""
123456 123456789 12345678 1234567 1234567890 12345 123123 111111 000000 654321 666666 121212 112233 123321
password password1 password123 passw0rd p@ssw0rd p@ssword passwort contraseña motdepasse admin administrator
root toor letmein welcome welcome1 iloveyou abc123 qwerty qwerty123 qwertyuiop 1q2w3e4r 1qaz2wsx qazwsx
zaq12wsx asdfgh asdfghjkl zxcvbnm dragon monkey master shadow superman batman football baseball soccer
hockey hunter2 trustno1 sunshine princess flower whatever starwars pokemon charlie michael jennifer thomas
jordan harley ranger buster soccer george computer michelle daniel hannah maggie jessica ashley bailey
andrew joshua amanda summer samsung google facebook internet secret login test test123 guest changeme
default pass pass123 temp temp123 demo access money qwe123 asd123 zxc123 aaaaaa abcabc abcdef abcd1234
a1b2c3 123qwe qweqwe q1w2e3r4 1234qwer passpass loveme freedom ninja mustang 7777777 888888 999999 159753
147258369 1111 0000 love sex god cheese banana orange purple yellow
""".split())


def is_register(path, method):
    """A password-setting request: a state-changing request to a REGISTER_PATHS path, however the path is spelled."""
    return bool(_PATHS) and method not in ("GET", "HEAD", "OPTIONS") and any(c in _PATHS for c in canon_views(path))


def passwords_in(body, content_type, query=b""):
    """Every value submitted under a password field, parsed exactly as the login path parses a sign-in. Returns
    [] when the body cannot be parsed (fail-open: we do not block a registration we cannot read -- the app will
    reject a malformed body itself) or when no password field is present."""
    try:
        pairs = _parse_pairs(body, content_type, query)
    except MalformedLogin:
        return []
    return [v for k, v in pairs if isinstance(k, str) and k.lower() in _FIELDS and isinstance(v, str) and v]


def weak_reason(password):
    """A reason string if the password is rejected by the offline checks (too short, or a known-common value),
    else None. No network."""
    if len(password) < BREACH_MIN_LENGTH:
        return "too short (minimum %d characters)" % BREACH_MIN_LENGTH
    if password.lower() in _COMMON:
        return "one of the most common breached passwords"
    return None


def _sha1_upper(password):
    # The HIBP range API is defined over SHA-1 of the password; the first 5 hex chars form the k-anonymity
    # prefix. SHA-1 is fixed by that protocol, not a Fortress choice, and the digest never leaves the box.
    return hashlib.sha1(password.encode("utf-8", "surrogatepass")).hexdigest().upper()  # nosec B324 - HIBP protocol


async def _hibp_count(password):
    """How many breaches HIBP has seen this password in, via the k-anonymity range API. Returns an int, or None
    when HIBP could not be reached / answered unusably (so the caller can apply BREACH_FAIL_OPEN). Only the first
    five hex chars of the SHA-1 are sent; the suffix is matched locally."""
    digest = _sha1_upper(password)
    prefix, suffix = digest[:5], digest[5:]
    try:
        import httpx
        async with httpx.AsyncClient(timeout=BREACH_TIMEOUT, follow_redirects=False, trust_env=False) as client:
            # Add-Padding asks HIBP to pad the response so its size never reveals how many suffixes matched.
            resp = await client.get(BREACH_API.rstrip("/") + "/" + prefix,
                                    headers={"Add-Padding": "true", "User-Agent": "Fortress"})
        if resp.status_code != 200:
            log.warning("breach check: HIBP returned HTTP %s", resp.status_code)
            return None
        for line in resp.text.splitlines():
            suf, _, count = line.strip().partition(":")
            if suf.upper() == suffix:
                try:
                    n = int(count)
                except ValueError:
                    return None
                return 0 if n <= 0 else n          # padding entries are returned with count 0
        return 0                                    # prefix answered, suffix absent: not breached
    except Exception as e:                          # noqa: BLE001 - network/parse failure -> unknown, fail per policy
        log.warning("breach check: HIBP unreachable (%s)", e)
        return None


async def screen(password):
    """Decide whether a prospective password may be set. Returns a short refusal reason, or None to allow.
    Offline checks first (always); then HIBP if BREACH_API is configured. On an HIBP failure, BREACH_FAIL_OPEN
    decides (default: allow)."""
    reason = weak_reason(password)
    if reason:
        METRICS.inc("fortress_breach_total", result="weak")
        return reason
    if FIPS_MODE:
        # The HIBP range API is defined over SHA-1 of the password -- a security use a FIPS provider forbids. In
        # FIPS mode we skip it and rely on the offline common-password list (already applied above).
        METRICS.inc("fortress_breach_total", result="fips-skip")
        return None
    count = await _hibp_count(password)
    if count is None:                               # HIBP unknown
        METRICS.inc("fortress_breach_total", result="unknown")
        return None if BREACH_FAIL_OPEN else "could not verify the password against the breach database"
    if count >= BREACH_MIN_COUNT:
        METRICS.inc("fortress_breach_total", result="breached")
        return "found in a known data breach (%d times)" % count
    METRICS.inc("fortress_breach_total", result="ok")
    return None


async def check(body, content_type, query, ip, path):
    """Screen every password field in a registration body. Returns a refusal reason for the first password that
    fails, or None to allow. Logs a security event on refusal."""
    for pw in passwords_in(body, content_type, query):
        reason = await screen(pw)
        if reason:
            security_event("breach-refused", logging.INFO,
                           "refused a password being set: %s (path %s)", reason, path[:80],
                           reason=reason, path=path[:200], ip=ip)
            return reason
    return None


def check_config():
    if REGISTER_PATHS:
        log.info("breached-password screening on for %s (min length %d, HIBP %s)", ", ".join(REGISTER_PATHS),
                 BREACH_MIN_LENGTH, "on" if BREACH_API else "off")


check_config()
