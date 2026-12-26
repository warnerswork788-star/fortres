# SOC 2 evidence checklist — what Fortress contributes, what you must produce

> **Not a certification, not advice.** SOC 2 is an audit of *your organization* against the AICPA Trust Services
> Criteria over a period (Type II = operating effectiveness over ~3–12 months). Software doesn't "have" SOC 2.
> Fortress can supply **technical evidence** for a subset of the Common Criteria; your org owns the policies,
> the operating record, and the auditor relationship. Use this to brief your auditor and scope your program.
> Companion to `docs/COMPLIANCE.md`, `docs/GATE0.md`, `docs/legal/`.

Legend: **F** = Fortress provides evidence/control · **O** = your Organization must provide (policy, process,
record) · **F+O** = Fortress contributes, you operate it.

## Common Criteria (CC)

### CC6 — Logical & physical access controls
| Ref | Control | Who | Fortress evidence / gap |
|---|---|---|---|
| CC6.1 | Logical access security (authn/authz) | F+O | Zero-trust per-request gate, sessions/CSRF, API keys (scoped), TOTP + WebAuthn MFA, `ADMIN_NETWORKS`-gated admin. **O:** your IdP, user lifecycle, access reviews. |
| CC6.1 | Encryption in transit | F+O | HTTPS-only cookies + HSTS, mTLS to backend. **O:** TLS termination config, cert management, at-rest encryption. |
| CC6.2/6.3 | Provisioning & deprovisioning | O | Tenant/key/session **revocation** exists (`tenant-remove`, `unban`, keyring rotation). **O:** the joiner/mover/leaver process and records. |
| CC6.6 | Boundary protection | F | Backend reachable only through the gate; NetworkPolicies in the Helm chart; rate/ban/threat-intel; fail-closed. |
| CC6.7 | Restrict movement of information | F+O | Secrets never logged; gate cookie stripped from upstream; per-tenant store + crypto isolation. **O:** data-flow/DLP policy. |
| CC6.8 | Malicious software prevention | F | Honeypots, bot/agent + JA4H fingerprint defenses, input/smuggling validation. |

### CC7 — System operations
| Ref | Control | Who | Fortress evidence / gap |
|---|---|---|---|
| CC7.1 | Vulnerability detection | F+O | CI: `pip-audit`, `bandit`, mutation, fuzzing, 570-case attack suite; weekly patched-image rebuild; self-improve scan. **O:** your scanning cadence across the fleet and a remediation SLA. |
| CC7.2 | Monitoring for anomalies | F+O | JSON logs, Prometheus metrics, alert webhooks, fingerprint/bot signals, `/selfcheck`. **O:** ship to a SIEM, define alerts, staff them. |
| CC7.3/7.4 | Incident response | F+O | `SECURITY.md` disclosure policy + severity targets (placeholders), tamper-evident audit log. **O:** the IR plan, on-call, response-time commitments, tabletop exercises (Gate 3). |
| CC7.5 | Recovery | O | Gateway is near-stateless and self-heals (fail-closed + orchestrator restart). **O:** backups/DR for your data and store, tested. |

### CC8 — Change management
| Ref | Control | Who | Fortress evidence / gap |
|---|---|---|---|
| CC8.1 | Changes authorized, tested, approved | F+O | PRs + required CI gates (static/unit/attacks/coverage/helm/docker/packages) + **signed releases, SBOM, provenance**; human-approved merges. **O:** your change-approval policy and ticketing record. |

### CC-other (governance you must own)
| Ref | Area | Who |
|---|---|---|
| CC1 | Control environment (org, roles, background checks, code of conduct) | **O** |
| CC2 | Communication of policies | **O** |
| CC3 | Risk assessment | **O** (Fortress's threat model in `fortress_app.py` SECURITY NOTES is an input) |
| CC4 | Monitoring of controls (internal audit) | **O** |
| CC5 | Control activities / policies | **O** |
| CC9 | Risk mitigation, **vendor management** | **O** (Fortress is one vendor; its SBOM + this repo are your evidence for *it*) |

## Additional categories (include only if in your SOC 2 scope)
- **Availability (A1):** Fortress contributes HA (multi-replica + shared store), overload shedding, self-heal, and
  the soak evidence (`docs/SOAK_PLAN.md`). **O:** capacity planning, SLA, DR tests.
- **Confidentiality (C1):** per-tenant isolation, secret handling, TLS. **O:** data classification & retention.
- **Processing Integrity / Privacy:** largely **O** (see `docs/legal/PRIVACY_DPA_OUTLINE.md`).

## How to use this
1. Give your auditor this table + `docs/COMPLIANCE.md` so they credit Fortress for the **F** rows and scope the
   **O** rows to your program.
2. Gather the Fortress-side evidence (CI run history, signed release attestations/SBOM, audit-log samples,
   `/selfcheck` output, the soak report, the independent pen-test report from Gate 0).
3. Stand up the **O** items — they are the bulk of SOC 2, and none of them are code Fortress can ship for you.

**Bottom line:** Fortress can hand an auditor solid technical evidence for parts of CC6/CC7/CC8; the control
*environment*, the operating *record over time*, and the independent *audit* itself are yours. Don't claim
"SOC 2" until a CPA firm has issued the report.
