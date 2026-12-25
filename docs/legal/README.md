# Legal outlines (Gate 2) — NOT legal advice

> **These are skeletons, not contracts.** They exist so you can brief a qualified lawyer quickly and not forget a
> section. Nothing here is legal advice, and none of it is fit to publish or sign as-is. A licensed attorney in
> your jurisdiction must draft and review the real documents before you sell anything. Fortress itself ships
> Apache-2.0 "as is, no warranty" — offering it as a *paid service* creates obligations the open-source licence
> does not cover, which is the whole point of this folder.

Gate 2 (see `docs/GATE0.md`) needs, at minimum:

| Document | Outline | Who must finalize |
|---|---|---|
| Terms of Service / Acceptable Use | `TERMS_OUTLINE.md` | counsel |
| Service Level Agreement | `SLA_OUTLINE.md` | counsel + ops (the numbers must match a passed soak) |
| Privacy Policy + Data Processing Addendum | `PRIVACY_DPA_OUTLINE.md` | counsel + privacy/DPO |

Also engage counsel on: limitation of liability and indemnification, **cyber/E&O insurance**, your compliance
roadmap (SOC 2 Type I → II; ISO 27001 if you sell to enterprise; GDPR/CCPA if you process EU/CA personal data),
and — because this is a *security* product — breach-notification obligations and any sector rules your customers
are bound by.
