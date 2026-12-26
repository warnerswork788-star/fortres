# Security policy

Fortress is a security layer, so a flaw in it can expose every system that relies on it. If you find a way past
it, or a way to make it lock out real visitors, please tell us privately first.

> **Operators: the time targets below are PLACEHOLDERS in `[brackets]`.** They are commitments you must set and
> then *staff* — with an on-call rota, a triage owner and a release path. A published response time you cannot
> keep is worse than none; do not ship these numbers until Gate 3 in `docs/GATE0.md` (incident response, on-call,
> status page) is actually in place. Fill in the brackets, delete this note, and keep the numbers honest.

## How to report

Use GitHub's private vulnerability reporting: the **Security** tab of this repository → **Report a vulnerability**
(only the maintainers can see it). Or email **[security@your-domain.example]** — PGP: **[fingerprint, or "on
request"]**. Please don't open a public issue or pull request for a vulnerability.

Helpful to include:
- what you could do (reach the app without a check, forge a session, get someone else banned, crash it…);
- the mode (gateway, forward-auth with which proxy, or which drop-in middleware) and its settings, secrets removed;
- the requests that show it, or a script. A failing test or a new case for `attacks/run_attacks.py` is ideal.

## Our commitments

| Stage | Target |
|---|---|
| **Acknowledge** we received your report | within **[2 business days]** |
| **Triage** — confirm reproducibility and assign a severity | within **[5 business days]** |
| **Status updates** while we work | at least every **[7 days]** |

### Remediation targets by severity
Measured from triage. Severity uses CVSS v3.1 (or the equivalent judgement below).

| Severity | What it means (for a security gateway) | Fix / mitigation target |
|---|---|---|
| **Critical** (CVSS 9.0–10) | Auth/isolation bypass: reach a protected app unverified, forge a session/MFA, cross-tenant access, RCE | **[72 hours]** to a fix or a mitigation |
| **High** (7.0–8.9) | Partial bypass, privilege escalation, admin-API or crypto weakness, DoS that locks out real users | **[7 days]** |
| **Medium** (4.0–6.9) | Weakness needing an unlikely precondition or non-default config; meaningful hardening gap | **[30 days]** |
| **Low** (0.1–3.9) | Defense-in-depth gaps, minor info disclosure | **[90 days]** or next scheduled release |

A confirmed problem gets: a fix, a regression test or attack that fails without the fix, a new signed release,
and — for Critical/High — a security advisory (GitHub Security Advisory / CVE) and notice on the **[status page]**.

## Coordinated disclosure & safe harbor

- Please give us **[90 days]** from report, or until a fix is released if sooner, before publishing details. We'll
  credit you in the advisory and release notes unless you ask us not to.
- **Safe harbor:** we will not pursue legal action for good-faith research that follows this policy — testing only
  your own instance (or one you're authorized to test), avoiding privacy violations and service degradation for
  others, not exfiltrating data beyond the minimum needed to demonstrate the issue, and giving us time to fix
  before disclosure. If in doubt, ask first at the contact above.
- **Do not** run volumetric/DoS floods against shared infrastructure, pivot to other systems, or access data that
  isn't yours.

## Scope

**In scope:** everything in this repository — gateway and forward-auth modes, the drop-in middleware in
`integrations/`, the multi-tenant control plane and admin API, the optional WebAuthn second factor, the Helm
chart, example configs and the Docker image.

**Out of scope:** flaws in the app Fortress protects; attacks that require the secrets Fortress is configured with
(`SERVER_SECRET`, `GATEWAY_SECRET`, `ADMIN_TOKEN`, tenant/WebAuthn secrets); and pure volume large enough to
saturate the network link in front of Fortress (that needs upstream DDoS protection). Known limits are listed
under "SECURITY NOTES" in `fortress_app.py`.

## Supported versions

Security fixes go into the latest release. Run the newest signed image or `main`. **[State your support window
here, e.g. "the current major version; the previous major for N months after a new major."]**
