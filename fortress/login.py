"""Fortress: login protection (gateway mode). Part of the fortress package; see fortress_app.py for the documentation.

Fortress reads the account name from sign-in requests to LOGIN_PATHS and judges your app's answer:
  - per account: after LOGIN_ACCOUNT_MAX failures in LOGIN_WINDOW, the account is locked for places that have not
    signed in to it before (password guessing spread over thousands of addresses);
  - per visitor: after LOGIN_VISITOR_MAX failures in LOGIN_WINDOW, whatever the accounts, the visitor is banned
    (credential stuffing: one visitor trying many accounts);
  - a successful sign-in marks the session and the address as known for that account, so they keep access while
    the account is locked and an attacker can't lock its owner out.
Account names are stored only as keyed hashes. Counts are sliding windows.
"""
from __future__ import annotations
import hashlib
import hmac
import json
import logging
import re
import unicodedata
from urllib.parse import parse_qs
from .config import (LOGIN_ACCOUNT_MAX, LOGIN_FAIL_STATUS, LOGIN_FIELDS, LOGIN_PATHS,
                     LOGIN_VISITOR_MAX, LOGIN_WINDOW, SECRET, STRIKE_LIMIT, log)
from .helpers import canon, canon_views, safe_strike, sliding_incr
from . import tenancy
from .observability import METRICS, security_event
from .stores import StoreDown, store

_PATHS = frozenset(canon(p) for p in LOGIN_PATHS)
KNOWN_TTL = 30 * 86400          # a place that signed in to an account stays known for 30 days


def is_login(path, method):
    """Sign-in attempts: any state-changing request to a LOGIN_PATHS path, however the path is spelled."""
    return bool(_PATHS) and method not in ("GET", "HEAD", "OPTIONS") and any(c in _PATHS for c in canon_views(path))


class _Pairs(list):
    """A JSON object's key/value pairs, kept as a list so duplicate keys stay visible (a plain list is a JSON
    array instead, which names no login field)."""


class MalformedLogin(ValueError):
    """A sign-in POST that Fortress cannot reduce to exactly one account: a body it cannot parse (bad encoding,
    too many fields, too deeply nested, a multipart body it cannot read), or one that names more than one account
    (a duplicated or conflicting login field). The gate rejects it instead of forwarding, so a malformed or
    parameter-polluted request cannot slip past the per-account lock the way a quietly-ignored one would."""


def _ct_boundary(content_type):
    """The boundary from a multipart Content-Type, as a real parameter. ';' is not a valid boundary character
    (RFC 2046), so splitting the header on ';' is safe, and reading boundary only as a top-level parameter stops
    a boundary= buried inside another quoted parameter (e.g. x="boundary=FOO") from being picked up instead."""
    for part in (content_type or "").split(";")[1:]:
        k, sep, v = part.partition("=")
        if sep and k.strip().lower() == "boundary":
            v = v.strip()
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                v = v[1:-1]
            return v
    return ""


# A ';'-delimited (or leading) parameter, so a substring buried in another parameter's quoted value can't trip it.
_MP_FILENAME = re.compile(rb'(?:^|;)\s*filename\*?\s*=', re.I)       # a file part (filename or filename*)
_MP_NAME_EXT = re.compile(rb'(?:^|;)\s*name\*\s*=', re.I)            # RFC 2231 extended name: fail closed
_MP_NAME = re.compile(rb'(?:^|;)\s*name\s*=\s*"([^"]*)"', re.I)
_MP_NAME_TOKEN = re.compile(rb'(?:^|;)\s*name\s*=\s*([^\s";]+)', re.I)


def _multipart_pairs(body, content_type):
    """(name, value) for the simple text fields of a multipart/form-data body. Minimal and strict, and matched to
    what lenient backends (Go's mime/multipart, Werkzeug, PHP) read, so a part Fortress skips is one the app skips
    too: otherwise a field the app acts on but Fortress misses would name an account that never gets counted,
    bypassing the per-account lock. Anything it cannot read cleanly raises MalformedLogin (fail closed)."""
    boundary = _ct_boundary(content_type)
    if not boundary:
        raise MalformedLogin("multipart without a boundary")
    sep = b"--" + boundary.encode("latin1")
    chunks = body.split(sep)
    if len(chunks) > 102:                      # 100 fields + preamble + closing: as for urlencoded
        raise MalformedLogin("multipart with too many parts")
    pairs = []
    for chunk in chunks:
        chunk = chunk.strip(b"\r\n")
        if not chunk or chunk == b"--":
            continue
        head, sawsep, value = b"", b"", b""
        for term in (b"\r\n\r\n", b"\n\n"):    # lenient parsers accept LF-only; split on whichever comes first
            head, sawsep, value = chunk.partition(term)
            if sawsep:
                break
        if not sawsep:
            continue
        dispo = next((ln for ln in re.split(rb"\r\n|\n", head)
                      if ln.lower().startswith(b"content-disposition:")), b"")
        if _MP_FILENAME.search(dispo):          # a file part, never a login field
            continue
        if _MP_NAME_EXT.search(dispo):          # name*=UTF-8'' : a lenient backend may read it; we can't be sure
            raise MalformedLogin("multipart field uses an extended name")
        name = _MP_NAME.search(dispo) or _MP_NAME_TOKEN.search(dispo)
        if not name:
            continue
        try:
            pairs.append((name.group(1).decode("utf-8"), value.decode("utf-8")))
        except UnicodeDecodeError:
            raise MalformedLogin("multipart field is not UTF-8") from None
    return pairs


def _parse_pairs(body, content_type, query=b""):
    """(key, value) string pairs from a form, JSON or multipart body AND the query string -- the exact, strict
    parsing account_name judges on, factored out so the breached-password screen reads a request the same way
    Fortress reads a sign-in (what we parse matches what a lenient backend parses). Raises MalformedLogin when a
    declared known format cannot be parsed."""
    ctype = (content_type or "").split(";")[0].strip().lower()
    try:
        if ctype == "application/x-www-form-urlencoded":
            form = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=100)
            pairs = [(k, v) for k, vs in form.items() for v in vs]
        elif ctype == "multipart/form-data":
            pairs = _multipart_pairs(body, content_type)
        elif ctype == "application/json" or ctype.endswith("+json"):
            # _Pairs keeps every top-level key, so a duplicated one (which json would otherwise collapse to its
            # last value) is still visible as parameter pollution. Only objects become _Pairs, so a top-level
            # JSON array stays a plain list and names no field.
            data = json.loads(body.decode("utf-8"), object_pairs_hook=_Pairs)
            pairs = [(k, v) for k, v in data if isinstance(v, str)] if isinstance(data, _Pairs) else []
        else:
            pairs = []
        if query:
            qform = parse_qs(query.decode("utf-8"), keep_blank_values=True, max_num_fields=100)
            pairs = list(pairs) + [(k, v) for k, vs in qform.items() for v in vs]
    except MalformedLogin:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise MalformedLogin("unparseable sign-in body") from None
    return pairs


def account_name(body, content_type, query=b""):
    """The account a sign-in request is for, from a form, JSON or multipart body AND the query string. None when
    nothing names a login field (an unrecognised content type included). Raises MalformedLogin when the body is
    declared as a known login format but cannot be parsed, or when more than one distinct account is named across
    the body and the query (parameter pollution). The query is read because frameworks that merge query and body
    parameters (Go's FormValue/ParseForm, Rails params, PHP $_REQUEST) would otherwise take the account from the
    query while Fortress, reading only the body, counted nothing -- the distributed-guessing case the lock is for."""
    pairs = _parse_pairs(body, content_type, query)
    # Every distinct account the request could be read as (across all login fields, counting duplicates).
    seen = {field: None for field in LOGIN_FIELDS}
    candidates = set()
    for k, v in pairs:
        if k in seen and isinstance(v, str) and v.strip():
            # drop control characters (incl. CR/LF): never part of a real account, and they would otherwise ride
            # into log lines / the hashed key unchanged.
            acct = "".join(c for c in unicodedata.normalize("NFKC", v) if c.isprintable()).strip().casefold()[:256]
            if acct:
                candidates.add(acct)
    if len(candidates) > 1:                    # duplicate or conflicting login fields: the app might pick another
        raise MalformedLogin("more than one account named")
    return candidates.pop() if candidates else None


def account_key(name):
    """Account names never reach the store in clear: a keyed hash, useless without the signing secret. In
    multi-tenant mode the active tenant's key is used (and the store entry is tenant-namespaced besides), so the
    same account name under two tenants is neither equal nor linkable."""
    ks = tenancy.secrets()
    return hmac.new(ks[0] if ks else SECRET, b"login-account\x00" + name.encode("utf-8", "surrogatepass"),
                    hashlib.sha256).hexdigest()[:32]


async def allowed(acct, ip, sid):
    """Before forwarding: False when the account is locked and this place hasn't signed in to it before."""
    if acct is None:
        return True
    fails = await sliding_incr("lf:" + acct, LOGIN_WINDOW, 0)
    if fails < LOGIN_ACCOUNT_MAX:
        return True
    keys = ["lk:%s:ip:%s" % (acct, ip)] + (["lk:%s:s:%s" % (acct, sid)] if sid else [])
    known = await store.multi([("x", k) for k in keys])
    return any(known)


async def judge(acct, ip, sid, status, path):
    """After your app answered: count a failure, or remember a successful place."""
    who = "s:" + sid if sid else ip
    if status in LOGIN_FAIL_STATUS:
        METRICS.inc("fortress_login_total", result="failed")
        visitor = await sliding_incr("lv:" + who, LOGIN_WINDOW)
        if acct is not None:
            n = await sliding_incr("lf:" + acct, LOGIN_WINDOW)
            if LOGIN_ACCOUNT_MAX <= n < LOGIN_ACCOUNT_MAX + 1:
                security_event("login-locked", logging.WARNING,
                               "account locked for new places after %d failed sign-ins (account %s)", n, acct[:12],
                               account=acct[:12], failures=int(n))
        if visitor > LOGIN_VISITOR_MAX:
            await safe_strike(ip, STRIKE_LIMIT, "login-failures", path, "s:" + sid if sid else None)
    elif 200 <= status < 400:
        METRICS.inc("fortress_login_total", result="ok")
        if acct is not None:
            for k in ["lk:%s:ip:%s" % (acct, ip)] + (["lk:%s:s:%s" % (acct, sid)] if sid else []):
                await store.set(k, KNOWN_TTL)


async def note_malformed(ip, sid, path):
    """A sign-in request the gate refused as malformed/ambiguous still counts as a failed attempt for the visitor,
    so refusing it is not a free way to probe. Keyed like judge()'s visitor count (per session if there is one,
    else per address), to avoid punishing a shared address."""
    who = "s:" + sid if sid else ip
    METRICS.inc("fortress_login_total", result="malformed")
    try:
        if await sliding_incr("lv:" + who, LOGIN_WINDOW) > LOGIN_VISITOR_MAX:
            await safe_strike(ip, STRIKE_LIMIT, "login-malformed", path, "s:" + sid if sid else None)
    except StoreDown:
        log.error("malformed sign-in not counted: security store unavailable")


def check_config():
    if LOGIN_PATHS:
        log.info("login protection on for %s (failures: %s)", ", ".join(LOGIN_PATHS),
                 ",".join(str(s) for s in sorted(LOGIN_FAIL_STATUS)))


check_config()
