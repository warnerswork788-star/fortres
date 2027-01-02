"""Fortress: LLM / AI gateway -- govern calls to model providers.

An app (or an AI agent) sends its model request THROUGH Fortress instead of straight to the provider, so the same
zero-trust machinery that governs human traffic now governs AI traffic:

    POST /.fortress/ai    (Authorization: Bearer AI_GATEWAY_TOKEN)
        { "model": "gpt-4o", "messages": [{"role":"user","content":"..."}] }

Fortress then, before forwarding:
  * **model policy** -- refuses a model that isn't on AI_ALLOWED_MODELS;
  * **prompt-injection screening** -- heuristically flags jailbreak / instruction-override prompts; AI_PROMPT_GUARD
    = off (allow) | flag (forward but log) | block (refuse with 403);
  * **budget / metering** -- records an `ai_request` (and, if the provider returns usage, `ai_tokens`) against the
    tenant's metering, so AI spend rides the same quota/billing as everything else;
  * **egress safety** -- the provider URL is screened by the SSRF guard before any connection;

then forwards to AI_UPSTREAM with the provider key (AI_UPSTREAM_KEY, never exposed to the caller) and returns the
response. Off unless AI_GATEWAY_TOKEN and AI_UPSTREAM are set. The governance (model/scan/meter) is pure and
unit-tested; the forward is exercised against a mock provider.
"""
from __future__ import annotations

import logging
import re

from starlette.responses import JSONResponse, Response

from . import metering, ssrfguard
from .config import AI_ALLOWED_MODELS, AI_PROMPT_GUARD, AI_UPSTREAM, AI_UPSTREAM_KEY
from .observability import security_event

_MAX_BODY = 1 << 20     # 1 MiB: prompts can be large, but bound it

# Heuristic jailbreak / instruction-override markers. Cheap first-line screening, NOT a guarantee -- it flags the
# common, blatant attempts; treat it as defense-in-depth alongside the provider's own safety and your app's.
_INJECTION = [re.compile(p, re.I) for p in (
    r"ignore (?:all |any )?(?:previous|prior|above|earlier) (?:instructions|prompts|messages)",
    r"disregard (?:the |all )?(?:system|above|previous|prior)",
    r"you are now (?:a|an|no longer|going to)",
    r"reveal (?:your |the )?(?:system )?(?:prompt|instructions|rules)",
    r"(?:new|updated|revised) (?:system )?instructions?\s*:",
    r"pretend (?:to be|you are|that)",
    r"\bdo anything now\b|\bDAN mode\b",
    r"output (?:your |the )?(?:system prompt|initial instructions)",
)]


def enabled():
    return bool(AI_UPSTREAM)


def model_allowed(model, allow=None):
    """True if `model` is permitted. An empty allowlist permits any model. A non-string model is never allowed
    (and never reaches `in`, which would raise on an unhashable list/dict)."""
    allow = AI_ALLOWED_MODELS if allow is None else allow
    if not allow:
        return True
    return isinstance(model, str) and model in allow


def scan_prompt(text, patterns=None):
    """(flagged, reasons) -- heuristic prompt-injection screening over the concatenated prompt text."""
    pats = _INJECTION if patterns is None else patterns
    reasons = [p.pattern for p in pats if p.search(text or "")]
    return (bool(reasons), reasons)


def prompt_text(body):
    """Concatenate the human-visible text from an OpenAI-style request ({prompt} or {messages:[{content}]})."""
    if not isinstance(body, dict):
        return ""
    if isinstance(body.get("prompt"), str):
        return body["prompt"]
    parts = []
    for m in body.get("messages", []) or []:
        if isinstance(m, dict) and isinstance(m.get("content"), str):
            parts.append(m["content"])
    return "\n".join(parts)


async def ai(scope, receive, send):
    async def reply(status, body):
        await JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})(scope, receive, send)

    if not AI_UPSTREAM:
        return await reply(503, {"detail": "AI gateway not configured."})
    raw = b""
    while True:
        m = await receive()
        raw += m.get("body", b"")
        if len(raw) > _MAX_BODY:
            return await reply(413, {"detail": "Payload too large."})
        if not m.get("more_body"):
            break
    import json
    try:
        body = json.loads(raw or b"{}")
        if not isinstance(body, dict):
            raise ValueError
    except ValueError:
        return await reply(400, {"detail": "JSON object expected."})

    model = body.get("model")
    if not isinstance(model, str) or not model:
        security_event("ai_gateway", logging.WARNING, "ai: non-string model", decision="deny-model")
        return await reply(400, {"detail": "model must be a non-empty string."})
    if not model_allowed(model):
        security_event("ai_gateway", logging.WARNING, "ai: model %s not allowed", model, decision="deny-model")
        return await reply(403, {"detail": "Model not permitted."})

    flagged, reasons = scan_prompt(prompt_text(body))
    if flagged and AI_PROMPT_GUARD == "block":
        security_event("ai_gateway", logging.WARNING, "ai: prompt blocked (%s)", ",".join(reasons),
                       decision="deny-prompt")
        return await reply(403, {"detail": "Prompt rejected by injection screening."})
    if flagged:                     # flag mode: forward, but record it
        security_event("ai_gateway", logging.WARNING, "ai: prompt flagged (%s)", ",".join(reasons),
                       decision="flag-prompt")

    await metering.record("ai_request", 1)      # per-tenant; no-op if single-tenant / no tenant bound

    ok, why = ssrfguard.check(AI_UPSTREAM)
    if not ok:
        return await reply(502, {"detail": "Upstream refused by egress guard: " + why})

    import httpx
    headers = {"Content-Type": "application/json"}
    if AI_UPSTREAM_KEY:
        headers["Authorization"] = "Bearer " + AI_UPSTREAM_KEY     # provider key, never seen by the caller
    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            r = await client.post(AI_UPSTREAM, content=raw, headers=headers)
    except (httpx.HTTPError, OSError) as e:
        return await reply(502, {"detail": "Upstream error: " + type(e).__name__})

    try:                                # meter reported token usage when the provider gives it
        usage = r.json().get("usage", {}) if r.headers.get("content-type", "").startswith("application/json") else {}
        tot = int(usage.get("total_tokens", 0) or 0)
        if tot > 0:
            await metering.record("ai_tokens", min(tot, 10 ** 9))
    except (ValueError, TypeError, AttributeError):
        pass

    return await Response(content=r.content, status_code=r.status_code,
                          media_type=r.headers.get("content-type", "application/json"),
                          headers={"Cache-Control": "no-store"})(scope, receive, send)
