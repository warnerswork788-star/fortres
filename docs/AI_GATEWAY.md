# LLM / AI gateway

Route your model‑provider calls **through Fortress** instead of straight to the provider, so AI traffic is
governed by the same zero‑trust machinery as everything else — and so one place holds the provider key, enforces
which models may be used, screens prompts, and meters spend.

Off unless `AI_GATEWAY_TOKEN` and `AI_UPSTREAM` are set.

## Endpoint

```
POST /.fortress/ai       (Authorization: Bearer AI_GATEWAY_TOKEN)
    { "model": "gpt-4o", "messages": [{"role":"user","content":"…"}] }
```

Before forwarding, Fortress:

1. **Model policy** — refuses a `model` not in `AI_ALLOWED_MODELS` (`403`).
2. **Prompt‑injection screening** — heuristically flags jailbreak / instruction‑override prompts. `AI_PROMPT_GUARD`:
   - `off` — allow;
   - `flag` (default) — forward, but log a `ai_gateway` security event;
   - `block` — refuse flagged prompts (`403`).
3. **Metering** — records an `ai_request` (and `ai_tokens` from the provider's `usage`, when present) against the
   tenant's metering, so AI spend rides the same quota/billing/rate‑card as the rest.
4. **Egress safety** — the provider URL is screened by the SSRF guard before any connection.

Then it forwards to `AI_UPSTREAM` with the provider key and returns the provider's response verbatim.

## Configure

| Variable | Meaning |
|---|---|
| `AI_GATEWAY_TOKEN` | Bearer token callers present. Enables the endpoint (with `AI_UPSTREAM`). |
| `AI_UPSTREAM` | Provider endpoint, e.g. `https://api.openai.com/v1/chat/completions`. |
| `AI_UPSTREAM_KEY` | Provider API key — sent to the provider, **never** returned to the caller. |
| `AI_ALLOWED_MODELS` | Comma‑separated model allowlist (empty = any). |
| `AI_PROMPT_GUARD` | `off` \| `flag` \| `block` (default `flag`). |

```bash
export AI_GATEWAY_TOKEN="$(openssl rand -hex 24)"
export AI_UPSTREAM="https://api.openai.com/v1/chat/completions"
export AI_UPSTREAM_KEY="sk-…"          # held by Fortress, never by the calling app/agent
export AI_ALLOWED_MODELS="gpt-4o,gpt-4o-mini"
export AI_PROMPT_GUARD="block"
```

## Honest limits

- The injection screening is **heuristic defense‑in‑depth**, not a guarantee — it catches the common, blatant
  override/jailbreak phrasings. Keep the provider's own safety and your app's validation.
- This slice is **non‑streaming** (it returns the full provider response); SSE/token streaming is a follow‑on.
- Per‑agent budgets apply when combined with agent governance (`docs/AGENTS.md`) + multi‑tenant metering.
- The provider key lives only in Fortress's config — callers hold the `AI_GATEWAY_TOKEN`, not the provider key.
