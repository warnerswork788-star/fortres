# Service Level Agreement — OUTLINE (not legal advice; counsel + ops must finalize)

**Do not publish numbers you have not demonstrated.** Every figure here must be backed by a passed Gate 0.2 soak
and your real operational capacity, then reviewed by counsel. Promising uptime/latency you can't meet is a
contractual liability.

1. **Scope** — which component the SLA covers (the gateway's availability), explicitly not the customer's backend.
2. **Uptime commitment** — `[e.g. 99.9%]` monthly, with a precise definition of "available" and how it's measured
   (your monitoring, the status page). Base the number on your HA design and the soak, not aspiration.
3. **Latency objective** — `[p99 added latency ≤ N ms at ≤ M RPS]`, matching what the soak actually sustained.
4. **Exclusions** — scheduled maintenance (with notice), customer-caused issues, backend/third-party failures,
   force majeure, abuse/DDoS beyond `[threshold]`.
5. **Measurement window & reporting** — calendar month; how customers see/measure; where the status page lives.
6. **Service credits** — the remedy table `[downtime → credit %]`, how to claim, the cap; credits as sole remedy.
7. **Support** — channels, severity definitions, **target response times per severity** `[P1/P2/P3…]`, hours of
   coverage / on-call. These must reflect a real support rota, not a wish.
8. **Incident & breach communication** — how and how fast customers are notified of incidents and security events
   (align with the breach-notification obligations in the ToS/DPA).
9. **Review** — how often the SLA and its numbers are revisited.
