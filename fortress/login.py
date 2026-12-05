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
import unicodedata
from urllib.parse import parse_qs
from .config import (LOGIN_ACCOUNT_MAX, LOGIN_FAIL_STATUS, LOGIN_FIELDS, LOGIN_PATHS,
                     LOGIN_VISITOR_MAX, LOGIN_WINDOW, SECRET, STRIKE_LIMIT, log)
from .helpers import canon, safe_strike, sliding_incr
from .observability import METRICS, security_event
from .stores import store

_PATHS = frozenset(canon(p) for p in LOGIN_PATHS)
KNOWN_TTL = 30 * 86400          # a place that signed in to an account stays known for 30 days


def is_login(path, method):
    """Sign-in attempts: any state-changing request to a LOGIN_PATHS path, however the path is spelled."""
    return bool(_PATHS) and method not in ("GET", "HEAD", "OPTIONS") and canon(path) in _PATHS


def account_name(body, content_type):
    """The account a sign-in request is for, from a form or JSON body; None if it names none."""
    ctype = (content_type or "").split(";")[0].strip().lower()
    try:
        if ctype == "application/x-www-form-urlencoded":
            form = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=100)
            values = {k: v[0] for k, v in form.items() if v}
        elif ctype == "application/json" or ctype.endswith("+json"):
            data = json.loads(body.decode("utf-8"))
            values = data if isinstance(data, dict) else {}
        else:
            return None
    except (UnicodeDecodeError, ValueError):
        return None
    for field in LOGIN_FIELDS:
        v = values.get(field)
        if isinstance(v, str) and v.strip():
            # One account however it is typed: Unicode compatibility forms, case and surrounding spaces.
            return unicodedata.normalize("NFKC", v).strip().casefold()[:256]
    return None


def account_key(name):
    """Account names never reach the store in clear: a keyed hash, useless without SERVER_SECRET."""
    return hmac.new(SECRET, b"login-account\x00" + name.encode("utf-8", "surrogatepass"),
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


def check_config():
    if LOGIN_PATHS:
        log.info("login protection on for %s (failures: %s)", ", ".join(LOGIN_PATHS),
                 ",".join(str(s) for s in sorted(LOGIN_FAIL_STATUS)))


check_config()
