# AI scraper policy class

AI training / RAG crawlers (GPTBot, ClaudeBot, CCBot, PerplexityBot, Bytespider, Google-Extended, Amazonbot,
Meta-ExternalAgent, …) are a **distinct class** from verified search engines and from generic bots. They
self-identify by User-Agent, so Fortress governs them on their own terms via `AI_SCRAPER_POLICY`:

| policy | effect |
|--------|--------|
| `off` (default) | no special handling (no behaviour change) |
| `allow` | let through (and skip generic bot friction) — e.g. if you *want* to be indexed |
| `limit` | `AI_SCRAPER_RATE` requests/min per IP (default 60), else `429` |
| `tarpit` | delay each request `AI_SCRAPER_TARPIT` s (default 1.0, max 30) — cheap for you, expensive for them |
| `block` | `403 Automated AI access not permitted.` |

`AI_SCRAPER_UAS` adds deployment-specific tokens. `selfcheck: ai_scraper_policy`; metric
`fortress_ai_scraper_total{name,action}`; the verdict is also surfaced in `ctx` for logging.

**Why separate:** verified search (Googlebot/Bingbot, rDNS-checked) stays **allowed** so you keep your SEO; AI
scrapers are a *business* decision (allow for reach, rate-limit/tarpit to protect origin cost, or block); and
neither is lumped into the generic bot/PoW path. **Honest scope:** this is **UA-based** — it governs bots that
honestly identify themselves (the overwhelming majority of the named ones). An AI scraper that *lies* about its
UA gets no free pass; it simply falls back under the normal bot defenses (JA4↔UA, client-integrity, risk budget,
PoW, rate limits). For the self-identifying crawlers, honoring their declared identity is exactly the point.
