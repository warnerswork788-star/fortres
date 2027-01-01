# Agent governance

A gateway blocks or allows. A platform **governs**: it recognises a non-human client — an AI crawler, a partner's
automation, an LLM agent acting for a user — as a first-class *identity* with a *budget*, instead of an anonymous
request to block or rate-limit by IP.

Fortress does this in `fortress/agents.py`. It is **off** unless you set `AGENTS` or `AGENT_PASSPORT`.

## How an agent is identified

1. **Passport (strong, recommended).** A signed bearer token you issue to a trusted agent. It is an HMAC over the
   agent id and an expiry, keyed by the same rotating keyring as sessions — so it is **tenant-bound** (a passport
   minted for one tenant can never verify for another) and **survives a key rotation** until it expires. The
   agent sends it in the `AGENT_PASSPORT_HEADER` (default `X-Fortress-Agent`). DNS-free and time-boxed.

2. **UA registry (classification only).** A configured map of agents recognised by a User-Agent substring. A UA
   is spoofable, so a registry match is only a *classification* — pair it with a passport, or with reverse/forward
   DNS verification (`crawlers.verified_crawler`), before trusting it to grant access.

A valid passport always wins over a UA match.

## Budgets

Each agent has a daily request **budget** (`budget_day` in its `AGENTS` entry, else the `AGENT_BUDGET_DAY`
default; `0` = unlimited). Over budget, the gate answers `429 Agent budget exceeded.` The counter uses the same
store as the tenant quota, so budgets are **tenant-isolated** automatically. Budgets are a *product* control and
fail **open** on a store outage — the gate's own safety limits and authentication still apply.

A recognised, in-budget agent is **governed here and skips** the block/limit handling of `AI_SCRAPER_POLICY`; an
unknown self-identifying scraper still falls through to that policy.

## Configure

| Variable | Meaning | Default |
|---|---|---|
| `AGENTS` | JSON registry: `{"<id>": {"ua": "<substring>", "budget_day": <N>}}` | `{}` |
| `AGENT_PASSPORT` | Accept signed passports in the header | `false` |
| `AGENT_PASSPORT_HEADER` | Header the passport is read from | `x-fortress-agent` |
| `AGENT_BUDGET_DAY` | Default per-agent daily cap when the entry sets none | `0` (unlimited) |

Example:

```bash
export AGENT_PASSPORT=true
export AGENTS='{"acme-rag": {"budget_day": 50000}, "partnerbot": {"ua": "PartnerBot/1.0", "budget_day": 5000}}'
```

## Issue a passport

Run with the **same `SERVER_SECRET`** as the deployment (the passport is signed with it):

```bash
fortress agent passport acme-rag 30          # valid 30 days
# -> acme-rag:1799999999:9f3c…   (hand this to the agent; it sends it in X-Fortress-Agent)
```

In multi-tenant mode, mint within the tenant's context so the passport binds to that tenant's key.

## What the agent id is used for

Once identified, the id is placed on the request context (`ctx["agent"]`), so it appears in security logs and
metrics (`fortress_agent_total{agent,action}`) and is available to the policy engine. **Policy allow/deny keyed on
the agent id**, and optionally treating a passported agent as an authenticated principal, is the next increment.
