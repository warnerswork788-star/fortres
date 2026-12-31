"""Redact secrets and PII from anything Fortress emits (SIEM, OpenTelemetry spans, structured logs, alerts).

Fortress's own log fields are curated, but two things routinely carry secrets anyway: **request paths / query
strings** (OAuth `code`, `access_token`, password-reset `token`, `;jsessionid=`), and any field a future caller
passes through without thinking (an `Authorization` header, a cookie). A log pipeline is a copy of your traffic;
leaking a bearer token into Splunk is as bad as leaking it anywhere else. This module masks both:

  * **sensitive field *keys*** (authorization, cookie, token, password, secret, api-key, ...) -> value replaced;
  * **sensitive *patterns* inside strings** (``name=value`` secrets in a URL/query, ``Bearer <x>``,
    ``;jsessionid=<x>``) -> just the secret replaced, the rest of the string kept for debugging.

On by default (``LOG_REDACT=0`` to disable, e.g. in a locked-down dev box). ``LOG_REDACT_EXTRA`` adds field-name
substrings to treat as sensitive. The functions are import-safe and never raise on odd input.
"""
import re

from .config import LOG_REDACT, LOG_REDACT_EXTRA

MASK = "***"

# A field key is sensitive if its normalised form (lowercased, '-'/'_' stripped) ends with one of these. Kept
# precise so ordinary keys survive: "status_code" / "reason" / "sid" (a hash) are NOT redacted, but "authorization",
# "set-cookie", "x_api_key", "client_secret", "jsessionid" are.
_KEY_SUFFIXES = (
    "authorization", "cookie", "setcookie", "token", "accesstoken", "refreshtoken", "idtoken",
    "password", "passwd", "secret", "clientsecret", "apikey", "privatekey", "bearer",
    "csrftoken", "sessionid", "jsessionid", "otp", "passcode", "credential", "credentials",
)
_EXTRA = tuple(s for s in (p.strip().lower() for p in (LOG_REDACT_EXTRA or "").split(",")) if s)

# Secret-bearing patterns inside free text (paths, query strings, messages). Each keeps the label and masks the
# value, so "/reset?token=abc123&uid=7" -> "/reset?token=***&uid=7" stays useful without the secret.
_PARAM = re.compile(
    r"(?i)\b(access_token|refresh_token|id_token|token|code|client_secret|secret|password|passwd|"
    r"apikey|api_key|otp|passcode|sig|signature|key)=([^&;\s\"']+)")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{4,}")
_JSESSION = re.compile(r"(?i)(;jsessionid=)[^;/?\s]+")


def enabled():
    return bool(LOG_REDACT)


def _key_sensitive(key):
    k = str(key).lower().replace("-", "").replace("_", "")
    return k.endswith(_KEY_SUFFIXES) or any(e and e in str(key).lower() for e in _EXTRA)


def text(value):
    """Mask secret-bearing patterns inside a string (URL/query params, Bearer/Basic creds, jsessionid). Leaves
    everything else intact. Non-strings are returned unchanged (scrub them via :func:`fields`)."""
    if not LOG_REDACT or not isinstance(value, str) or not value:
        return value
    s = _PARAM.sub(lambda m: "%s=%s" % (m.group(1), MASK), value)
    s = _BEARER.sub(lambda m: "%s %s" % (m.group(1), MASK), s)
    s = _JSESSION.sub(lambda m: m.group(1) + MASK, s)
    return s


def fields(mapping):
    """Return a copy of a field mapping with sensitive-keyed values masked and string values pattern-scrubbed."""
    if not LOG_REDACT or not isinstance(mapping, dict):
        return mapping
    out = {}
    for k, v in mapping.items():
        if _key_sensitive(k):
            out[k] = MASK
        elif isinstance(v, str):
            out[k] = text(v)
        elif isinstance(v, dict):
            out[k] = fields(v)
        elif isinstance(v, (list, tuple)):
            # A sink that logs list/tuple-valued fields (e.g. a list of header lines) must not smuggle a secret
            # past redaction just because it is inside a sequence: scrub string items, recurse into dict items.
            out[k] = type(v)(text(x) if isinstance(x, str) else fields(x) if isinstance(x, dict) else x for x in v)
        else:
            out[k] = v
    return out
