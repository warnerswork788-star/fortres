"""Fortress: data-loss prevention (DLP) scanner.

Find -- and optionally mask -- sensitive data in text: the egress counterpart to the gate's ingress controls.
Where ``redact.py`` scrubs secrets from what Fortress *logs*, this classifies sensitive *data classes* anywhere
(a response body, an export, a file): credit-card numbers (Luhn-validated, so random digit runs aren't flagged),
US SSNs, AWS access keys, JWTs, PEM private-key blocks, and bearer/authorization tokens.

Pure and dependency-free, so it is fully unit-tested and usable offline via ``tools/dlp.py``. Wiring it into the
live proxy response path (buffer a bounded text/JSON body, scan, flag or mask) is a documented next increment --
it is intentionally not hooked into the streaming response here rather than landed unverified.
"""
from __future__ import annotations

import re

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_AWS = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
_PEM = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")
_BEARER = re.compile(r"(?i)\b(?:authorization:\s*)?bearer\s+[A-Za-z0-9._\-]{12,}")
_CARD_CANDIDATE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")   # 13-19 digits, internal spaces/dashes only (no trailing)


def _luhn(digits):
    s, alt = 0, False
    for d in reversed(digits):
        d = int(d)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        s += d
        alt = not alt
    return s % 10 == 0


def _cards(text):
    out = []
    for m in _CARD_CANDIDATE.finditer(text):
        digits = re.sub(r"[ -]", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn(digits):
            out.append(m.group())
    return out


_DETECTORS = [
    ("credit_card", _cards),
    ("private_key", lambda t: _PEM.findall(t)),
    ("aws_key", lambda t: _AWS.findall(t)),
    ("jwt", lambda t: _JWT.findall(t)),
    ("ssn", lambda t: _SSN.findall(t)),
    ("bearer_token", lambda t: _BEARER.findall(t)),
    ("email", lambda t: _EMAIL.findall(t)),
]


def _preview(s):
    s = str(s)
    return s[:4] + "…" if len(s) > 4 else "…"      # never echo a full secret in a finding


def findings(text):
    """List of {type, count, sample} for each sensitive data class present in `text`. The sample is masked."""
    text = text or ""
    out = []
    for name, fn in _DETECTORS:
        hits = fn(text)
        if hits:
            out.append({"type": name, "count": len(hits), "sample": _preview(hits[0])})
    return out


def redact(text):
    """Return `text` with every detected sensitive value replaced by a [REDACTED:<class>] marker."""
    if not text:
        return text
    text = _PEM.sub("[REDACTED:private_key]", text)
    for digits in _cards(text):
        text = text.replace(digits, "[REDACTED:credit_card]")
    for rx, tag in ((_AWS, "aws_key"), (_JWT, "jwt"), (_SSN, "ssn"), (_BEARER, "bearer_token"), (_EMAIL, "email")):
        text = rx.sub("[REDACTED:%s]" % tag, text)
    return text


def scan_json(obj):
    """Walk a JSON-like object and return findings over all string values (keys included as context)."""
    out = []

    def walk(o):
        if isinstance(o, str):
            out.extend(findings(o))
        elif isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                walk(v)
    walk(obj)
    # merge by type
    merged = {}
    for f in out:
        m = merged.setdefault(f["type"], {"type": f["type"], "count": 0, "sample": f["sample"]})
        m["count"] += f["count"]
    return list(merged.values())
