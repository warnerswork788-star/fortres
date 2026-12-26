# Security controls map — what Fortress covers, and what stays yours

Fortress is **one layer**: the HTTP security gateway at the edge. Defense in depth means it should be *a* strong
control, never mistaken for your whole security program. This maps common controls (the kind on any hardening
checklist) to what Fortress **provides**, what it **supports** (you wire/configure it), and what is **out of
scope** (your org, network, endpoints, and data own it). It's written to hand an auditor or a buyer so the
boundary is explicit — and honest.

**Legend:** ✅ provided by Fortress · 🟡 supported / you configure the rest · ⬜ out of scope (your responsibility)

## Identity & access control
| Control | | Fortress | Your responsibility |
|---|---|---|---|
| Zero-trust (per-request) | ✅ | Every HTTP request re-verified — browser challenge/PoW, session + CSRF, JA4H fingerprint, bot/agent defenses, honeypots; no trust from network position; backend reachable only through the gate | Device-health posture, non-HTTP protocols, your IdP |
| Multi-factor auth | ✅ | Built-in **TOTP** (authenticator app) **and phishing-resistant WebAuthn / passkeys** (`WEBAUTHN_RP_ID`, hardware keys / platform passkeys) as interchangeable gate-enforced second factors on configured paths; SMS deliberately not used | Enrolling users, MFA on your own IdP and consoles |
| Least privilege | 🟡 | Runs least-privilege itself (non-root container UID 10001, dropped caps), `ADMIN_NETWORKS`-gated admin, scoped API keys, per-tenant isolation | User/service permission model across your org |
| RBAC | ⬜ | — (tenant isolation + an admin token, not app user roles) | Role model for your app's users (your app / IdP) |

## Network & data protection
| Control | | Fortress | Your responsibility |
|---|---|---|---|
| Encryption in transit | 🟡 | HTTPS-only cookies + HSTS; **mTLS to the backend** (`UPSTREAM_CA`/`UPSTREAM_CLIENT_CERT`) | TLS 1.2/1.3 termination at your LB/ingress; cert lifecycle |
| Encryption at rest | ⬜ | — (near-stateless; no customer data store) | AES-256 for your DBs, backups, disks |
| Network segmentation | 🟡 | Model requires the backend be private (only Fortress fronts it); Helm chart ships **NetworkPolicies** (only the ingress/Prometheus may reach it) | VLAN/micro-seg of the wider network |
| Input validation | ✅ | Path canonicalization, request-smuggling/desync defenses (CL/TE, framing), header-size/method limits, honeypots, duplicate-header handling | App-layer validation specific to your business logic |
| Secret management | 🟡 | Signing-key **rotation keyring** (`SERVER_SECRET` + `SERVER_SECRET_OLD`), env/secret-manager-friendly, no secrets in images | A dedicated secrets manager + automated rotation for *your* app's credentials |
| Email auth (SPF/DKIM/DMARC) | ⬜ | — (not email) | Your mail/DNS |

## Monitoring & incident response
| Control | | Fortress | Your responsibility |
|---|---|---|---|
| Centralized logging & alerting | 🟡 | Structured **JSON logs**, **Prometheus metrics** (`METRICS_TOKEN`), alert webhooks, and a **tamper-evident audit hash-chain** (`tools/verify_audit.py`) | Shipping to a SIEM; immutable/WORM storage; retention |
| Automated patch management | 🟡 | **Weekly patched-image rebuild**, hash-pinned deps audited in CI, signed releases + SBOM/provenance, the self-improve scan | OS/firmware/fleet patching and its timelines |
| 3-2-1 immutable backups | ⬜ | — (state is ephemeral and reconstructible) | Backups of your data (3-2-1, immutable/air-gapped) |
| Documented IR plan | 🟡 | `SECURITY.md` + self-diagnosis (`/.fortress/selfcheck`), `/readyz`, alerting feed the plan | The plan itself, committed response times, on-call, tabletop exercises |

## Abuse, availability & resilience (Fortress's core strengths)
| Control | | Fortress |
|---|---|---|
| Rate limiting / bans | ✅ | Per-IP/session/global rate limits, automatic bans, network-level limits |
| Threat intelligence | ✅ | Block lists / threat-intel feeds, auto-refreshed with last-good fallback |
| L7 flood / slowloris | ✅ | `GuardedH11Protocol`, overload shedding, adaptive proof-of-work |
| Login protection | ✅ | Password-guess throttling + lockout on your sign-in paths (`LOGIN_PATHS`) |
| Breached-password screening | ✅ | HIBP k-anonymity check |
| Self-healing | ✅ | Fail-closed + recover, stale-connection drop, self-diagnosis, orchestrator-driven restart (see `docs/SELF_HEALING.md`) |
| Multi-tenancy | ✅ | Per-tenant isolation (store + crypto), per-tenant upstreams, quotas, control plane |

## Human & operational
| Control | | Notes |
|---|---|---|
| Macro/script restrictions | ⬜ | Endpoint/OS policy — not a gateway's job |
| Phishing & awareness training | ⬜ | Org process (Fortress's bot/agent defenses cut some automated attack traffic, but that is not training) |

---

## Where Fortress plugs in (integration surface)
It's built to drop into whatever you already run — the gateway is one small container/process:
- **Reverse proxy / forward-auth:** nginx, Traefik, Caddy, Envoy, HAProxy, Apache (tested configs in `integrations/`).
- **Kubernetes:** Helm chart with Ingress-NGINX, Traefik, Istio, and Envoy Gateway / Gateway API, plus NetworkPolicies — all exercised on a real cluster in CI.
- **App middleware (trust-only-Fortress):** Python, Node, Go, PHP, Ruby, Java (`integrations/`, `examples/`).
- **Deployment forms:** OCI image (ghcr.io), docker-compose, Helm, `systemd` (billing), from source via uvicorn, and a single-file standalone build.

## Toward "universal" — honest roadmap
Fortress already runs on **any OS with a container runtime** (the portable path) and in front of **any HTTP app
in any language**. To make non-container, per-OS installs first-class — buildable next, none blocked on the
external gates:
- `systemd` unit for the **gateway itself** (today there's one for the billing job).
- OS packages: `.deb` / `.rpm`; a **Homebrew** formula (macOS/Linux); a **Windows service** wrapper; a macOS
  `launchd` plist; a one-line installer script.
These are packaging/distribution — they widen *where it runs*, not what it does, and don't change the security
posture above.

## The honest boundary
Fortress is a strong **edge layer** and the abuse/availability column is genuinely its wheelhouse. It is **not**
your whole security program: RBAC, at-rest encryption, backups, email auth, endpoint policy, SIEM storage, fleet
patching and the incident-response *organization* remain yours. And offering Fortress itself as a paid service
still requires the external gates in `docs/GATE0.md` (independent audit + production soak + legal/ops) — building
more features doesn't change that.
