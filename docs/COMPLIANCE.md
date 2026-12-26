# Compliance & governance mapping — what Fortress gives you, what stays yours

> **Read this first.** Compliance with a framework (NIST, CIS, ISO 27001) or a regulation (GDPR, HIPAA, PCI‑DSS)
> is an **organizational program and an attestation**, not a feature a piece of software can "have." Fortress is
> **one technical control layer**: it *implements specific technical controls* and *produces evidence* that help
> you satisfy parts of these frameworks. It is **not itself "compliant,"** and this document is **not legal or
> compliance advice** — pair it with an auditor and counsel (see `docs/legal/`, `docs/GATE0.md`). Claiming a
> product is "HIPAA/PCI/GDPR compliant" is a category error; the honest statement is "helps satisfy control X."

Companion to `docs/CONTROLS_MAP.md` (per‑control scope) and `docs/READINESS.md` (go/no‑go).

## 1. Access revocation on termination / offboarding
What the gateway does **today** (admin API, token + `ADMIN_NETWORKS`):
- **Offboard a tenant:** `POST <ADMIN_PATH>tenant-remove {"id": …}` — its hostnames stop resolving (unknown host → 404), its store namespace and per‑tenant signing keyring are no longer used, and it leaves the Host allowlist. Routing to that tenant ends immediately.
- **Revoke a session / API key / address:** `POST <ADMIN_PATH>unban` and the ban mechanism cover `s:<session id>`, `k:<key name>`, an IP, or a network; sessions also expire at `SESSION_TTL`. An API client that is removed/rotated can no longer authenticate.
- **Rotate secrets:** the `SERVER_SECRET` + `SERVER_SECRET_OLD` keyring lets you retire a key (invalidating what it signed) with no downtime.

**Stays yours (not a gateway concern):** deprovisioning OS/SSH/VPN accounts, cloud IAM, SaaS seats, and the HR‑triggered joiner/mover/leaver process. Fortress revokes *access through the gate*; it does not manage your identity provider or hosts.

## 2. Third‑party & vendor risk
For **Fortress's own supply chain** (it being a dependency you adopt):
- Dependencies are **hash‑pinned** (`requirements.lock`, `requirements-ai.lock`) and audited in CI (`pip-audit`, `bandit`); releases ship an **SBOM + signed image + provenance**; a **weekly rebuild** pulls security fixes.
- A **vendor/API key** you issue can be **scope‑limited** to path prefixes (`API_KEY_PATHS`), and **revoked** (`unban k:<name>`) — directly serving "limit vendor API scopes" and "revocation plan per provider" for clients of *your* gateway.

**Stays yours:** vetting *your* third parties for SOC 2 Type II / ISO 27001, limiting the scopes *you* grant them, and maintaining an exit/revocation plan for each. Fortress can be one well‑behaved vendor in that process (point your reviewers at this repo, the SBOM, and `SECURITY.md`); it can't vet your other vendors.

## 3. Framework control mapping (Fortress **helps satisfy** — you provide the rest)
| Framework | Area | How Fortress helps |
|---|---|---|
| **NIST CSF 2.0** | Protect (PR.AA access control, PR.DS data‑in‑transit) | Zero‑trust per‑request verification, MFA/TOTP, session/CSRF, HTTPS/HSTS, mTLS to backend |
| | Detect (DE.CM continuous monitoring) | JSON logs, Prometheus metrics, bot/anomaly + fingerprint signals, alerts |
| | Respond/Recover | Bans/blocklists, fail‑closed + self‑healing, tamper‑evident audit trail |
| **NIST SP 800‑53** | AC (access control), AU (audit), SC (system/comms protection), SI (system integrity) | AC: gate + API keys + `ADMIN_NETWORKS`; AU: hash‑chained audit log + `verify_audit`; SC: TLS/mTLS, rate/flood control; SI: input validation, smuggling defenses, patch cadence |
| **CIS Controls v8** | 4 (secure config), 6 (access mgmt), 8 (audit logs), 13 (network monitoring/defense) | Hardened defaults + config guardrails; token/network‑gated admin; structured + tamper‑evident logs; L7 rate/ban/threat‑intel |
| **ISO/IEC 27001** | Annex A A.5/A.8 (access), A.8.15/8.16 (logging/monitoring), A.8.23/8.26 (web/app security) | Access control + logging/monitoring + request‑layer application security as a documented control |

These are **mappings, not certifications.** An auditor decides whether your *implementation* of these satisfies a control; Fortress is the technical means for the subset above.

## 4. Regulated data (GDPR / HIPAA / PCI‑DSS)
Fortress helps with specific **technical safeguards** — encryption in transit (front it with TLS), access control, audit logging, breach *detection* signals, and keeping customer data on your backend (Fortress is near‑stateless; see the data map in `docs/legal/PRIVACY_DPA_OUTLINE.md`). It does **not** make you compliant with any of these:
- **GDPR:** needs your lawful basis, DPA, data‑subject rights, retention, and a privacy program (`docs/legal/`).
- **HIPAA:** needs a BAA with each vendor, your Security/Privacy Rule program, and scoping of PHI — Fortress is not a covered entity or BA by itself.
- **PCI‑DSS:** if cardholder data flows through, your whole CDE must be assessed; Fortress covers only its segment’s technical requirements (e.g., parts of Req 1/6/8/10), never the full standard.

## The honest bottom line
Fortress already implements the **technical controls and evidence** these items point to (revocation, scoped keys, hardened supply chain, audit/logs/metrics). The **frameworks and regulations themselves are programs you run and attestations you earn** — with an auditor and counsel — not switches in a gateway. This doc makes the mapping explicit so your assessors can credit Fortress for exactly what it does, and no more.
