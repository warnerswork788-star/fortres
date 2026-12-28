"""
Hardened FastAPI app and gateway, v33 (defense in depth, not a guarantee). Python 3.11+.

Run:
    pip install fastapi uvicorn            # optional: redis
    export SERVER_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")
    export ALLOWED_HOSTS=example.com       # your real hostnames, comma-separated
    export TRUSTED_PROXIES=10.0.0.0/8      # only if behind a reverse proxy/CDN
    uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol --host 0.0.0.0 --port 8000 \
        --no-proxy-headers --no-server-header --timeout-keep-alive 5 --limit-concurrency 200 --ws-max-size 1048576

Optional env: FORCED_RATE_MAX, FORTRESS_DATA_DIR (default ~/.local/share/fortress, mode 0700), POW_BITS, OVERLOAD_IP_MAX,
STORE=sqlite|redis|memory (default sqlite: any number of workers on ONE host; redis: several
hosts; memory: single worker only), REDIS_URL, STORE_PATH, APP_DB, GLOBAL_RATE_MAX, GLOBAL_MINT_SOFT, SOFT_LIMIT,
RATE_LIMIT_MAX, RATE_LIMIT_WINDOW,
AUTH_RATE_MAX, SESSION_RATE_MAX, BAN_TTL, STRIKE_LIMIT, STRIKE_TTL, MAX_BODY_BYTES,
POW_DIFFICULTY, SESSION_TTL, STORE_TIMEOUT, BIND_IP (tie sessions to client IP), TRUST_UNIX_SOCKET
(proxy talks to you over a unix socket), COOKIE_SECURE ("false" only for plain-HTTP dev),
FAIL_OPEN (allow traffic if Redis is down; default closed), LOG_LEVEL, TRUST_CLOUDFLARE (default true),
CLOUDFLARE_IPS (override Cloudflare's published ranges).
v28 env: SERVER_SECRET_OLD (comma-separated retired signing keys, still accepted while rotating); ATTACK_SOFT
(strikes/min before proof-of-work hardens); AUDIT_LOG (path for the tamper-evident hash-chained audit log);
BREACH_CHECK + REGISTER_PATHS (+ PASSWORD_FIELDS, BREACH_API, BREACH_MIN_COUNT, BREACH_MIN_LENGTH,
BREACH_FAIL_OPEN) for breached-password screening; TOTP_SECRETS + TOTP_PATHS (+ TOTP_DIGITS, TOTP_STEP, TOTP_TTL,
TOTP_TRY_MAX) for the gate's TOTP second factor; UPSTREAM_CA / UPSTREAM_CLIENT_CERT / UPSTREAM_CLIENT_KEY /
UPSTREAM_TLS_VERIFY for mutual TLS to the backend.

v33: WebAuthn / passkey second factor (phishing-resistant, stronger than TOTP) -- OPTIONAL and OFF unless
     WEBAUTHN_RP_ID is set. Like TOTP it is enforced AT THE GATE with NO user database: WEBAUTHN_CREDENTIALS is an
     operator allowlist of registered authenticators (mint entries at SEC/webauthn/register -- inert until added),
     a request to a WEBAUTHN_PATHS path needs a valid session PLUS a WebAuthn assertion from an allowlisted
     credential, and the SAME session-bound MFA cookie is issued -- so WebAuthn and TOTP are interchangeable strong
     factors (either satisfies the gate). The cryptographic verification (attestation/assertion, COSE keys,
     signature, rpIdHash/origin/flags/sign-count) is delegated to the vetted `py_webauthn` library, NEVER
     hand-rolled; challenges are single-use and session-bound via presence keys (no value storage needed), with a
     sign-count regression check. New fortress/webauthn.py + SEC/webauthn/{options,verify,register-options,register}
     endpoints + a step-up page. `webauthn` is an OPTIONAL dependency (requirements-webauthn.txt); the core install
     stays lean and unchanged, and startup refuses clearly if WEBAUTHN_RP_ID is set without the package. Proven
     headless by tests/test_webauthn.py: a cryptography-only ES256 software authenticator drives register +
     authenticate end to end, and replay, an unknown credential and a phishing origin are all rejected (CI installs
     the optional package so these run in the required unit check). Full suite 834 passed, attack suite 570/0.

v32: multi-tenancy foundation (Gate 1 of the path to paid/subscription use; see docs/GATE0.md). OFF by default --
     with MULTI_TENANT unset nothing changes, there is one implicit tenant and every stored key and signature is
     exactly as before (full suite byte-for-byte unchanged, attack suite 570/0). When MULTI_TENANT=1 + TENANTS_FILE
     (a JSON table of tenants: id, hostnames, optional upstream_url, a 32+ char signing secret and optional retired
     keys), each request is resolved to a tenant by its validated Host and isolated from every other tenant in TWO
     independent layers, both at a single choke point so no call site changes:
       - STORE: every key is namespaced t:<id>:... (stores.Guarded), so one tenant's bans/limits/sessions/
         challenges/login-lockouts are invisible and untouchable to another;
       - CRYPTO: every cookie/session/challenge/MFA MAC is keyed to that tenant's own keyring (helpers._h/_h_valid),
         so a token minted for one tenant is cryptographically invalid for any other -- isolation in depth.
     New module fortress/tenancy.py (Tenant, Registry with strict validation that refuses duplicate ids/hostnames,
     weak/short secrets and malformed upstreams; a contextvar bound per request). This is the isolation core and is
     proven by tests/test_tenancy.py; the live Host->tenant routing + per-tenant upstream selection in the
     middleware/gateway, plus the control plane and billing, are the next increments and remain gated behind Gate 0
     (independent audit + production soak) before any paid launch.
     [routing] Live Host->tenant routing now wired: in multi-tenant mode the middleware resolves each HTTP and
     WebSocket request to a tenant by its validated Host and binds it for the whole request (store namespace +
     signing key), refusing unknown hosts (404) before any gate work; tenant hostnames are unioned into the Host
     allowlist. The gateway keeps one keep-alive pool per backend and forwards each request to the bound tenant's
     own upstream_url (never sharing connections across tenants), falling back to the global UPSTREAM_URL for a
     tenant that sets none. Proven end to end by tests/test_tenant_routing.py (two tenants, two backends: each
     host reaches its own backend, unknown host -> 404, and tenant A's session is rejected on tenant B over the
     wire). Still off by default; full suite 807 passed, attack suite 570/0.
     [metering] Per-tenant usage metering + quota (multi-tenant only). Each request forwarded to a tenant's
     backend is counted in that tenant's own namespaced store (day + month buckets: meter:req:...); if the
     tenant's plan sets policy.quota_day, the gate answers 429 for that tenant alone once the daily cap is passed,
     until the day rolls over. Counting fails open (a store outage never blocks a request). The admin API gains
     `GET <ADMIN_PATH>usage[?period=day|month]` returning per-tenant request counts -- the billing-pipeline hook
     (a meter/invoice job polls it with the admin token); no billing SDK or key lives in the gate. New module
     fortress/metering.py; proven by tests/test_metering.py (per-tenant isolation, quota 429 end to end over the
     wire, fail-open on store down, off when no tenant bound, snapshot export). Full suite 813 passed, 570/0.
     [control-plane] Runtime tenant onboarding + readout behind the existing admin token + ADMIN_NETWORKS (no new
     public surface; admin is dispatched before tenant binding, so it runs globally). The registry gained loop-safe
     upsert/remove (rebuild the host map and ALLOWED_HOSTS with no await between validate and swap) and atomic
     persistence to TENANTS_FILE (temp + rename). Admin API: GET <ADMIN_PATH>tenants (every tenant, NEVER secrets),
     POST <ADMIN_PATH>tenant (create/update, validated, persisted -- routes immediately), POST
     <ADMIN_PATH>tenant-remove. Proven by tests/test_control_plane.py end to end: onboard a tenant at runtime and
     it routes to its backend at once, a hostname already owned by another tenant is refused, remove stops it
     routing (unknown host -> 404), the tenants file is kept in step, and the readout never leaks a secret. Full
     suite 818 passed, attack suite 570/0. Remaining before any paid launch: a Gate-1 re-audit of the multi-tenancy
     boundary, and Gate 0 (independent audit + production soak) with the legal/ops layers.

v31: deep-span testing (test where the existing suites hadn't looked). Audited every regex for ReDoS (clean --
     all anchored char-classes, no backtracking) and worst-case parser timing within input bounds (clean). Then
     attacked the one under-tested direction -- the BACKEND -> Fortress path -- with a scriptable malicious/buggy
     upstream, which found two real bugs in gateway mode, both now fixed with regression tests:
  1. Connection-pool poisoning. A backend that sent extra bytes after its response (an overrun, a pipelined
     second response, or a CL/TE response desync) had its keep-alive connection pooled with those bytes still on
     the wire -- so the NEXT request on that pooled connection was served the stale/leftover bytes as its
     response (cross-request, potentially cross-client, corruption). Fix: Upstream.release no longer pools a
     connection that has h11 trailing_data; such a connection is dropped.
  2. Response-side CL/TE hang. A backend response carrying BOTH Content-Length and Transfer-Encoding (a desync
     signal, or a buggy app) had its hop-by-hop Transfer-Encoding stripped but kept the stale Content-Length, so
     the client waited forever for bytes that never came. Fix: when the backend response was chunked, drop its
     Content-Length too (RFC 9112: TE supersedes CL); the ASGI server re-frames the body.
     Both only affect gateway mode and the backend direction; the gate's request-side handling is unchanged
     (attack suite 570/0). A new coverage-guided parser fuzz target was also added earlier this round; the
     >100M-execution campaign across it and the request fuzzer found no product bug.

v30: external penetration-test retest (a classmate's authorized scan of a live instance). The one finding it
     reported as MEDIUM -- a "TE.CL request-smuggling desync" -- is NOT a smuggling vulnerability: reproduced live
     with raw sockets, a CL+TE request is rejected with 400 by the gate (as before), the backend is never reached,
     and the "desync" is single-connection HTTP pipelining of the client's OWN bytes, every one of which is still
     fully gated (the report's own evidence shows the "smuggled" request getting 403/401, i.e. gated not bypassed,
     and its byte-identical probes giving opposite verdicts across runs -- the signature of a measurement
     artifact). No gate bypass, no backend desync, no cross-connection effect (all three tested and ruled out).
     The report's WebSocket item was "not observable" because Fortress 403s the Upgrade pre-routing -- working as
     intended. One legitimate hardening came out of it and is applied: a request with ambiguous framing (CL+TE, a
     non-chunked Transfer-Encoding, or a duplicate Content-Length/Transfer-Encoding) is now rejected AND the
     connection is closed (Connection: close), so trailing bytes can never be parsed as a pipelined second
     request -- RFC 9112 6.1, and defense in depth if any other proxy is ever placed in front. Keep-alive is
     unchanged for normal and valid-chunked requests. No change to what is accepted or forwarded.

v29: review follow-ups (judging an external improvement list). Most items were already handled or deliberate and
     left as-is -- MemoryStore needs no lock (single asyncio loop, no await inside any read-modify-write; now
     stated in its docstring); the import-time fail-fast and the globals() re-export are intentional; the demo
     routes are already unreachable in gateway/forward-auth mode; _strip_own_cookie's ';' split is correct per
     RFC 6265. Three were worth acting on:
  1. Readiness vs liveness: /healthz stays unconditional liveness; a new /readyz (/.fortress/readyz in edge mode)
     returns 200 only when the security store answers within STORE_TIMEOUT, else 503, so a load balancer /
     Kubernetes can drain an instance whose store is down without killing a healthy process. Both skip the
     overload bucket like /healthz did.
  2. Block-list fetches (feeds) now use trust_env=False, matching the alert webhook, so an ambient HTTP(S)_PROXY
     can't silently redirect security-data fetches. (SSRF here was already low: BLOCKLIST_URLS are operator-set,
     the response must parse as an IP list, is size-capped, and a "looks wrong" guard rejects junk.)
  3. A compatibility test now FAILS (not skips) if GuardedH11Protocol's slowloris guard is inactive for the
     pinned uvicorn -- the connection tests only skipped in that case, which could hide a silent protection-off
     regression on a uvicorn/h11 bump. The worst-case multi-replica ban/revocation window is now documented.
     No change to the request path.
  4. CI: the two long-standing red checks are fixed. CodeQL's config now uses paths-ignore instead of a paths
     include list (plus build-mode none): a paths entry that named the FILE fortress_app.py made the Python
     extractor's autobuilder walk it as a directory and abort with NotADirectoryError on every run, including on
     main; listing only directories to ignore fixes it while keeping fortress_app.py in scope. The kind-istio job
     installs Istio's Helm charts from the official GitHub release tarball (pinned by digest) instead of the
     release GCS bucket that rate-limits runner IPs. Both are CI-only; no change to Fortress itself.
  5. Full-codebase security audit (ultrathink pass + a live break-in against the gateway). The gate held on every
     vector; two hardening fixes to the v28 additions, both found by reasoning, confirmed by a live attack:
     - MFA precedence. A TOTP-protected path (TOTP_PATHS) is now ALWAYS held to the second factor: it is never
       treated as an open path, never reachable with an API key, and never skipped for an allowlisted IP. Before,
       an operator who also listed such a path as open / under an API key (or left API_KEY_PATHS empty) could
       reach it without MFA. A live gateway with /admin set as TOTP-protected AND open AND API-key-reachable now
       refuses every no-second-factor path (verified end to end).
     - Audit chain survives key rotation. The tamper-evident log's MAC is now verified against the whole signing
       keyring, so rotating SERVER_SECRET (moving the old value to SERVER_SECRET_OLD) no longer makes already-
       written audit entries fail to verify; records are still signed with the primary key.
     Also: /readyz caches its store probe for 1 second so a probe flood can't become a store call per request.

v28: depth beyond the gate. The gate itself has held across ~1,700 attacks and repeated AI review; this round adds
     controls for the surfaces a hardened gate does not cover on its own -- a leaked key, reused/breached
     credentials, and after-the-fact tamper detection -- plus stronger assurance.
  1. Signing-key rotation. SERVER_SECRET is still the one key everything is signed with, but SERVER_SECRET_OLD may
     list retired keys that are still ACCEPTED when verifying session cookies and proof-of-work challenges. A
     leaked or ageing secret can now be rotated with no downtime and no mass logout: set the new SERVER_SECRET,
     move the old value into SERVER_SECRET_OLD, and already-issued cookies keep working until they expire; drop
     the old value afterwards. Retired keys are held to the same strength bar as the primary.
  2. Breached-password screening (opt-in, gateway mode). On a request that SETS a password to a REGISTER_PATHS
     path (sign-up, change-password), Fortress refuses a known-breached or trivially weak password before it
     reaches the app -- NIST SP 800-63B's "screen new passwords against compromised lists". A built-in common-
     password list needs no network; the Have I Been Pwned range API is used via k-anonymity, so only the first
     five hex chars of the password's SHA-1 ever leave the box. Login is never screened (that would lock out the
     legitimate owner of a breached-but-real password).
  3. Second factor at the gate (opt-in, TOTP, RFC 6238). With TOTP_SECRETS set, a request to a TOTP_PATHS path
     needs a valid 6-digit authenticator code on top of a browser session; Fortress then sets a short-lived,
     session-bound MFA cookie. This puts MFA in front of an app that has no MFA of its own. Codes are checked in
     constant time, a +/-1 step window absorbs clock skew, and each accepted code is burned so it cannot be
     replayed. (WebAuthn/passkeys are stronger but need a browser authenticator and attestation flow that cannot
     be driven headless here; TOTP is the portable, testable baseline.)
  4. Tamper-evident audit log (opt-in). With AUDIT_LOG set, every security event is also appended as a keyed,
     hash-chained JSON line: each record carries the MAC of the one before it, keyed with SERVER_SECRET, so a
     line cannot be edited, reordered, removed or forged without breaking the chain. `python -m tools.verify_audit
     <file>` checks it (and exits non-zero on a break), so an attacker who gains write access to the logs still
     cannot quietly rewrite history.
  5. Adaptive proof-of-work. The difficulty boost that already responded to a session-mint flood now also responds
     to attack pressure (recent strike rate, ATTACK_SOFT): challenges get harder, up to the existing +3-bit cap,
     while an attack is underway and ease off when it stops -- so real visitors are taxed only during a flood.
  6. JA4H request fingerprinting. Each forwarded request gets a JA4H fingerprint (the FoxIO standard) exposed to
     your app as X-Fortress-JA4H and counted in metrics, so a SIEM/WAF/your app can correlate and act on the
     request *shape* even when the User-Agent is spoofed. Fortress does not ban on it by default (UA-vs-shape
     heuristics cause false positives); it computes, exposes and measures it.
  7. Mutual TLS to the backend (opt-in, gateway mode, https upstream). UPSTREAM_CLIENT_CERT lets Fortress present
     a client certificate so the backend can require mTLS and reject anyone who is not Fortress at the transport
     layer -- defence in depth behind the X-Fortress-Auth header. UPSTREAM_CA verifies the backend against a
     private CA. Disabling verification is refused in production.
  8. Assurance. Property-based tests (Hypothesis) now cover the new parsers and the keyring/MFA tokens; the
     release image ships with an SBOM and SLSA provenance attached (buildkit) and is cosign-signed (its keyless
     signature verified at release). New config is REFUSED, not just warned, where it would weaken a production
     deployment (weak retired keys, TLS verification off). No change to the existing request path unless you opt
     into these features.
     (v30 fix: the v28 release step mistakenly ran `cosign verify-attestation` on the buildkit SBOM/provenance,
     which are OCI in-toto attestations, not cosign-signed ones -- so it failed the first time a release was cut
     from it. The step now signs and verifies the image signature; the SBOM/provenance remain attached and are
     inspected with `docker buildx imagetools inspect` / `cosign download attestation`.)

v27: deployment guardrails. Most real break-ins go around a gateway, not through it -- misconfiguration is the
     usual door -- so startup now flags the three configs that matter most: a long-but-low-entropy SERVER_SECRET
     (it keys every session and ban signature, so a guessable value lets them be forged); FAIL_OPEN while guarding
     an app (a store outage then lets every request through unchecked, instead of the safe default of refusing with
     503); and gateway mode with no GATEWAY_SECRET (your app then cannot tell gate traffic from a request sent
     straight to it, so anyone who can reach the app's address bypasses the gate). In dev/local (COOKIE_SECURE off,
     or only local ALLOWED_HOSTS) these are loud warnings; on a real deployment (COOKIE_SECURE on, a non-local
     host) they are REFUSED at startup -- each with a documented escape hatch (FAIL_OPEN_ACK, GATEWAY_NO_SECRET_ACK)
     so a deliberate choice is still possible -- so a careless operator can't silently ship the bypass. No change
     to request handling.

v26: a second review pass with two other model families (Google Gemini and xAI Grok) to catch what the Opus
     pass missed. Most of what they reported was again false alarms, checked against the code (an upstream-EOF
     "infinite loop" that h11 actually turns into a clean error; a sliding-window crash that cannot happen because
     the store returns 0, not None; dot-segment and encoded-slash open-path/login bypasses already blocked by
     _is_open and canon; an X-Forwarded-Host injection already stopped by the gate's ALLOWED_HOSTS check; a
     slow-body DoS already bounded by BODY_TIMEOUT), and some were deliberate, documented trade-offs (the login
     concurrency TOCTOU, the per-session visitor count's reliance on the proof-of-work mint cost, and treating a
     3xx on the login path as a success, which is how a redirect-after-login app signals one). Eight were real
     and are fixed with tests; the last three are a harder look at the multipart/login parsing Grok kept probing.
  1. Fixed: _trusted() (the guard that stops the gate striking/banning its own proxy, and the test that decides
     whether to read X-Forwarded-For) could not recognise an IPv6 proxy. It parsed the address with ip_address(),
     which rejects both the /64 prefix client_ip() collapses IPv6 to and the ::ffff: IPv4-mapped form a proxy
     bound to :: presents. So an offence behind an IPv6 proxy could ban the proxy's whole /64, and a mapped proxy
     had its X-Forwarded-For ignored. It now matches like the allow/block lists do (unwrapping and CIDR aware).
     Flagged independently by both families.
  2. Fixed: a multipart sign-in field with an unquoted name (name=user, which Go and other lenient backends read)
     was skipped, so account_name() saw no account and the per-account lock was bypassed -- the same class as
     v25's multipart fix, one spelling further. Unquoted token names are now read too.
  3. Fixed: canon() (used for login-path and honeypot matching) did not drop ;matrix parameters, but servlet
     containers (Tomcat, Jetty) strip them before routing, so POST /login;x=y reached the app as /login while
     is_login() saw /login;x=y and skipped login counting. canon() now strips ;params per segment. This only
     changes what Fortress classifies on; the raw path is still proxied unchanged.
  4. Fixed: check_session() called int() on the cookie's expiry field after a digit check but with no length cap,
     the same quadratic-parse exposure _json_int already guards against. Capped at 20 digits before int().
  5. Fixed: a WebSocket client that earned a ban after its socket opened kept receiving server pushes until the
     session deadline if it stayed silent, because the ban was checked only on an inbound frame. The once-a-second
     watchdog now enforces the ban too.
  6. Fixed: the multipart sign-in parser could be dodged three more ways, each letting a lenient backend read a
     login field Fortress missed (so the account went uncounted): a "filename=" substring buried in another
     parameter's quoted value was mistaken for a file part; LF-only line endings were not recognised; and the
     boundary was taken by a naive search that a decoy boundary= in another parameter could hijack. The boundary
     is now read as a real Content-Type parameter, both line endings are accepted, "filename" is matched as an
     actual parameter, and an RFC 2231 extended name (name*=) -- which we cannot read with certainty -- is
     refused rather than skipped.
  7. Fixed: account_name() read only the body, so an app that merges query and body parameters (Go's FormValue,
     Rails params, PHP $_REQUEST) could take the account from the query string while Fortress counted nothing --
     the distributed-guessing case the per-account lock exists for. The query string is now read too, and naming
     different accounts in the query and body is treated as parameter pollution (refused).
  8. Fixed: a sign-in account name is stripped of control characters (including CR/LF) before it is logged or
     hashed, so it cannot forge a second log line if logs are not in JSON form.

v25: fixes from a stronger AI review (Claude Opus). It reported 17 issues; 6 were real (each checked against the
     code, then fixed with a test), the other 11 were false alarms or deliberate, documented trade-offs (one of
     them, an alert-text escape, was reverted when the attack suite showed the alert formatter already neutralises
     attacker text).
  1. Fixed: a logged-out (revoked) session cookie was downgraded to anonymous only after the gate had already
     read the store for a session, so it skipped the per-network ban and rate limit and got the 10x per-session
     per-IP bucket. A revoked cookie from a banned network could therefore still get through. The gate now
     re-reads the anonymous counters when it finds a cookie revoked.
  2. Fixed: sign-in bodies the gate could not reduce to exactly one account were forwarded uncounted, so the
     per-account lock could be skipped with a multipart body (now parsed), an unparseable one (too many fields,
     too deeply nested, not UTF-8 -- now refused, not a 500), or a duplicated/conflicting login field (parameter
     pollution -- now refused). Well-formed single-account sign-ins are unchanged.
  3. Fixed: a client header whose name used underscores (X_Fortress_Verified, X_Forwarded_For) was forwarded to
     your app, where CGI/WSGI/PHP fold "_" to "-" and it could collide with the header the gate sets. Dropped now,
     as nginx does by default.
  4. Fixed: read_json accepted an overflowing number (1e999) as Infinity despite promising no NaN/Infinity.
  5. Fixed: reverse-DNS lookups for search-engine verification ran in the shared default thread pool, where an
     attacker's slow DNS could starve other work; they now have their own pool.
  6. Fixed: a client disconnecting at the right moment could cancel the shared allow/block-list refresh and leave
     the lists marked fresh without reloading, holding off a just-added block entry; the refresh is shielded now.

v24: an AI review of every module (18 of 19 reported issues were false alarms, checked against the code) and the
     one real fix it led to.
  1. Fixed: a block or allow list entry written in IPv4-mapped IPv6 form (::ffff:203.0.113.9) was stored as an
     IPv6 address and matched nothing, because incoming addresses are normalised to IPv4 first. Entries are now
     normalised the same way, so either spelling matches the same visitors (the whole-list version of this was
     v22's fix). Found by the AI review, confirmed with a failing test.
  2. tools/ai_review.py (each module reviewed for security holes) and attacks/ai_attack.py (a model sends real
     attacks at a local Fortress; only breaches the harness can prove are reported) — developer tools, through
     OpenRouter, free models by default. Fortress itself does not depend on them. See the README.

v23: apps and scripts with API keys, attacks spread over many addresses, the firewall, and honest test numbers.
  1. API_KEYS (gateway and plug-in mode): apps, scripts and other servers send X-Fortress-Key instead of solving the
     browser check. Fortress keeps only hashes; each key has its own rate limit (API_KEY_RATE_MAX), strikes and bans,
     and can be limited to paths (API_KEY_PATHS). A wrong key is an offence; cross-site requests never use a key.
     `python tools/fortress_admin.py new-key NAME` makes one. Your app sees X-Fortress-Verified: key:NAME.
  2. Per network (a /24 for IPv4, a /48 for IPv6): a request limit for visitors without a session (NET_RATE_MAX), a
     limit on verification attempts (NET_SESSION_MAX), and a network ban once NET_BAN_AFTER of its addresses are
     banned. Never for private networks or ones holding your proxies; sessions keep working; the appeal stays open.
  3. Optional network-owner database (ASN_DB, iptoasn.com's file): BLOCK_ASNS refused outright, HOSTING_ASNS (cloud
     and hosting companies, where most bots run) must do HOSTING_BITS more proof-of-work.
  4. tools/fortress_firewall.py copies bans and block lists into nftables, so a banned attacker is also shut out of
     SSH, databases and everything else on the machine. One table of its own, replaced in a single step.
  5. Fixed: bans on IPv6 visitors could not be lifted with `unban` (the admin API now takes the address, its /64,
     net:<range> and k:<key name>).
  6. Fixed: under connection pressure, each new connection closed up to 16 waiting connections instead of only the
     excess (closed connections leave uvicorn's list later, and were counted again). Found by the new tests.
  7. Correction: the mutation-testing results published since v18 ("232 ... all caught", v22's "310 in all") were
     wrong. tools/mutate.py copied only part of the project, so one test file failed to import in every copy and
     every planted bug looked caught. The tool now copies everything and refuses to run unless an unbroken copy
     passes its tests. Run properly over every function of the security modules, the old tests caught 690 of
     1,377 planted bugs: the request gate, the gateway proxy, the WebSocket relay, plug-in mode and the connection
     guard were checked only by the attack suite, not by unit tests.
  8. 321 new unit tests check each of those decisions at its exact edge (620 in all). Of the 1,318 planted bugs
     the tool now makes, 123 change nothing a test could observe (a buffer size, a longer store lifetime, a log
     line); each is listed with its reason in tools/mutation-accepted.txt and stops being skipped as soon as its
     line changes. The last full run caught 1,193 of the 1,195 others; the 2 it missed now have tests, each
     checked to fail with its bug planted. An earlier draft of this item said "all 1,231 caught"; a full run then
     showed 63 surviving, and each now has a test or a reviewed entry. Removing a statement that only logs no
     longer counts as a bug.
  9. Attacks W42, W43, FA22: API keys through the gateway and every proxy, and attackers renting a whole network.
 10. Fixed: after a HEAD request the gateway closed its connection to your app instead of reusing it.
 11. Fixed: tools/mutate.py left a test run going forever when a planted bug made it hang; it now kills the whole
     run when its time is up.

v22: IPv6 visitors and the address lists; more proof for v21's features.
  1. Found by attack W40: BLOCK_IPS, ALLOW_IPS, the admin block/allow lists and BLOCKLIST_URLS were matched against
     the address as grouped for bans (an IPv6 /64), which matched nothing, so they never applied to IPv6 visitors.
     They now see the exact address; a /64 given anyway is blocked if any entry touches it and allowed only if an
     entry covers all of it.
  2. Every Fortress in the attack suite loads a block list with poisoned entries (half the internet, private
     networks, loopback, the attackers' own range) that must be ignored; listed addresses are attacked through every
     proxy and middleware (FA21, W40), and a restart with the list's publisher down or sending garbage (W41).
  3. Mutation testing covers sign-in protection, block lists, the sliding-window helpers and the gateway's proxy
     step: 83 more planted bugs, all caught (310 in all). [Not true: see v23, item 7.]

v21: sign-in protection, block lists of known-bad networks, weekly security patches.
  1. LOGIN_PATHS (gateway mode): failed sign-ins are limited per account (LOGIN_ACCOUNT_MAX in LOGIN_WINDOW), so
     password guessing spread over thousands of addresses locks the account for new places, while places that
     signed in to it before keep access (an attacker can't lock the owner out). A visitor failing on many accounts
     (credential stuffing) is banned after LOGIN_VISITOR_MAX. Account names are read from form or JSON bodies,
     normalised (case, spaces, look-alike Unicode) and stored only as keyed hashes. Attacks W37-W39.
  2. BLOCKLIST_URLS: spamhaus-drop, tor-exits or your own https:// lists, refreshed in the background
     (BLOCKLIST_REFRESH), saved for restarts, last good copy kept when a download fails or looks wrong. Entries that
     would block private networks, your proxies, your allowlist or a huge range are ignored. CI downloads the real
     lists weekly to catch format changes.
  3. .github/workflows/rebuild.yml rebuilds the latest release on the newest base image every week, checks it, and
     publishes it signed for x86-64 and ARM as :vN and :vN-pYYYYMMDD. Fortress's code never changes there.

v20: every limit is a sliding window.
  1. Following v19's fix, the remaining fixed clock windows were replaced, so none of these can be doubled by timing
     requests around a boundary: appeals by banned addresses (APPEAL_MAX per hour), the proof-of-work boost during a
     minting flood (GLOBAL_MINT_SOFT; it used to lapse at the start of every minute), each address's share while
     overloaded (OVERLOAD_IP_MAX), WebSocket messages per connection (WS_RATE_MAX) and the example app's notes
     quota (NOTES_PER_IP_HOUR). Each has a regression test that pins the clock to the boundary and fails on v19.

v19: limits that hold at every moment, ARM images, a tested install guide.
  1. Found by attack B17 on a CI run that crossed a minute boundary: the cap on sessions per address
     (AUTH_RATE_MAX) counted fixed clock minutes, so a bot timing its requests around the boundary could mint up to
     twice the cap (38 instead of 20 in the regression test). It now uses a sliding window like the other limits.
  2. Found by attack O03: overload was judged on fixed clock seconds, so during a flood the first requests of each
     second (including cross-site ones that should be shed first) were served as if there were no overload. It
     is now judged on a sliding second.
  3. Release images for x86-64 and ARM (arm64) under one name; CI builds and runs the arm64 image under emulation.
  4. docker-compose.release.yml runs the signed image pinned by digest (read-only, no capabilities), and a CI job
     follows QUICKSTART.md with it: port on 127.0.0.1 only, app unpublished, bots get the check page, a scanner is
     banned and only that visitor.

v18: more places to plug in, and more proof.
  1. Envoy and Istio (FORWARD_AUTH=envoy, examples/envoy.yaml): ext_authz describes the request in the path;
     tested through real Envoy 1.36. HAProxy (examples/haproxy/, a Lua action, FORWARD_AUTH=nginx) through real
     HAProxy 2.8. Apache in front of gateway mode (examples/apache.conf): all 58 gateway attacks through Apache.
  2. Every proxy must fail closed: with Fortress stopped, nothing reaches the app (FA20). FA06 also tries ten
     spellings of the decision path from outside.
  3. Drop-in middleware for Go (net/http), PHP, Ruby (Rack) and Java (Servlet filter), each tested in a real
     server (Go, PHP's server, Puma, Jetty 12) with the forward-auth and middleware attacks.
  4. Found by fuzzing with real sessions: a request carrying two User-Agent (or Host, Origin, Sec-Fetch-*...)
     headers could be judged on one copy while the app read the other. Fortress now refuses repeated
     decision headers (config.NO_DUPLICATES).
  5. Coverage measured in CI (unit tests plus the attack suite); mutation testing (tools/mutate.py, weekly in CI):
     232 deliberately broken security decisions, all caught by the tests. [Not true: see v23, item 7.]
  6. The Helm chart on a real Kubernetes cluster in CI (kind, the last ingress-nginx release, TLS): attacks through
     the cluster and the NetworkPolicy checked from another pod.
  7. ingress-nginx is retired upstream, so the chart also targets Traefik (Ingress or Gateway API), Envoy Gateway
     (Gateway API, SecurityPolicy ext_auth) and Istio (CUSTOM AuthorizationPolicy). Each is attacked on kind in CI.
  8. Found by MW06 (a fake Fortress sending damaged answers to every middleware): the WSGI and Rack middleware let a
     request through when Fortress's answer was cut off or declared more than 2 MiB (Python's read(n) and Ruby's
     Net::HTTP both accept a short body silently). Both now answer 503, like the others. Every port also refuses
     an answer with more than 100 headers.
  9. The Redis store keeps one client per event loop; unit tests and coverage also run against Redis. New tests pin
     what FAIL_OPEN may skip (counters, bans) and what it never may (Host, honeypots, sessions, CSRF), and that
     bans and block lists written by another replica, or kept through a store outage, are enforced.
 10. Gateway mode's client to your app is tested against apps that refuse connections, hang, close early, send
     garbage or let a pooled connection go stale: each fails cleanly, a request with a body is never sent twice,
     and no slot of the 200-request limit leaks. HSTS on proxied responses is tested too.

v17: operations, integration and assurance.
  1. Monitoring: Prometheus metrics (METRICS_TOKEN), Slack-compatible alerts for bans, attacks, store and app
     outages (ALERT_WEBHOOK_URL), JSON logs (LOG_FORMAT=json). Alert text is neutralised: attacker-chosen paths
     can't mention, link or format anything.
  2. Admin API and CLI (ADMIN_TOKEN, ADMIN_NETWORKS, tools/fortress_admin.py): status, unban, block and allow lists
     shared by every copy through the store; BLOCK_IPS / ALLOW_IPS settings.
  3. Load-tested with wrk (attacks/benchmark.py). Bottlenecks fixed: a pooled h11 client to your app replaces
     httpx, whose pool was the bottleneck; Redis work batched in one MULTI/EXEC round trip (479 -> 971 req/s); SQLite
     counters in one UPSERT ... RETURNING, run on the event loop when the database is free.
  4. Drop-in middleware with no proxy needed (integrations/): ASGI, WSGI and Express/Node. Attack-tested with the
     19 forward-auth attacks plus 5 aimed at the middleware (decision endpoint spellings, forged X-Forwarded-For
     chains, path/method/client headers, chunked oversized uploads, fail-closed when Fortress is down).
  5. Helm chart (charts/fortress): NetworkPolicy, non-root/read-only pods, refuses unsafe values; checked in CI and
     the rendered chart attacked through the ingress-nginx emulation.
  6. Supply chain: hash-locked dependencies (requirements.lock, --require-hashes), base image by digest, actions by
     commit SHA, Dependabot, Sigstore-signed releases with SBOM and provenance.
  7. Coverage-guided fuzzing of whole requests (fuzz/, atheris): no crash, no 500, no header injection, and no
     request without a session ever allowed outside an open path.
  8. The code is split into the fortress/ package; this file stays the entry point and re-exports every name.
  9. Found by the new middleware tests: in plug-in mode, page pacing crashed (500) instead of answering 429,
     because the retry time was passed as headers. Requests were still refused; nginx hid it by turning every
     refusal into 403. FA15 now fails on any server error.
 10. CI on every push: unit tests, bandit, pip-audit, the attack suite through real nginx, Caddy and Traefik and
     the three middlewares on memory/SQLite/Redis, the Helm chart, fuzzing and the Docker image.

Fixed in v16 by testing what v15 had left untested (Kubernetes, Traefik, Redis with several copies, real DNS):
  1. Kubernetes: the container refused to start on the manifest's root-owned volume ("owned by another user").
     A data dir owned by someone else now gets a private subfolder fortress-<uid> (0700, symlinks refused).
  2. Kubernetes: the example exposed /.fortress/auth through the public ingress, so anyone could ask Fortress for
     verdicts on made-up requests. Only the browser-check pages are routed to Fortress now.
  3. Traefik removes Upgrade from auth requests, which hid WebSocket handshakes from the cross-site WebSocket
     check; Sec-WebSocket-Key now marks a handshake too. Behind a load balancer Traefik reported the balancer as
     every visitor: the example now uses trustForwardHeader with its entry point's trustedIPs, and strips
     client-sent X-Forwarded-Uri/-Method/-Host so the request description still can't be chosen by a client.
  4. A hung store (Redis not answering) held every request open: store calls now time out (STORE_TIMEOUT,
     default 2 s) and fail closed with 503; Redis sockets get the same timeout.
  5. Search engines: verification results were cached per address only, so one wrong claim from a crawler's
     address could lock out the real crawler for 10 minutes; now cached per address and claimed engine.
  6. Real Traefik 3.6 (19 attacks): the example Traefik config set no upload limit, so an 11 MB upload reached the
     app; it now has a 10 MB buffering limit like the nginx and Caddy examples.

Plug-in mode (v15, envoy v18): FORWARD_AUTH=nginx|traefik|caddy|envoy. Your existing proxy (nginx auth_request, Traefik
  forwardAuth, Caddy forward_auth, Kubernetes ingress-nginx auth-url) keeps routing and asks Fortress about every
  request at /.fortress/auth; Fortress serves only its browser check under /.fortress/. Ready configs: examples/.
  - Only TRUSTED_PROXIES may ask (required setting). The named proxy's headers are the ONLY description of the
    original request that is read; another proxy's headers or duplicate copies (a client trying to get /admin
    judged as an open webhook path) are refused. The gate's own paths are never judged as "your app".
  - nginx understands only 2xx/401/403 from auth: refusals become 401 (check page via error_page) or 403, with
    the real status in X-Fortress-Status. Traefik/Caddy return the real status and the check page directly.
  - X-Fortress-Verified/-Crawler/-Auth are always returned (crawler "none" for people): Caddy 2.6 passed a
    literal "{http.reverse_proxy.header...}" placeholder to the app when a copied header was missing.
  - Caddy sends WebSocket handshakes to the auth endpoint with Upgrade on: answered over HTTP (denial response).
  - The check page's ?rd= return path (ingress auth-signin) only goes to a page on the same site.
  Tested: 19 attacks each through a REAL nginx and a REAL Caddy running the shipped example configs.
  Found by them: the example Caddyfile removed client headers AFTER forward_auth (Caddy's directive order), which
  deleted Fortress's headers; fixed with a route block.

Closed in v14 (the former gateway limits), each attacked by a new series in attacks/run_attacks.py:
  1. Search engines: DNS-verified crawlers (reverse + forward lookup, never User-Agent) may GET/HEAD pages, so
     sites stay in search results. Lookups fail closed, are cached and capped (CRAWLER_DNS_MAX/min), so fake
     "Googlebot" floods can't bypass the gate or become a DNS flood. googleusercontent.com is not trusted.
  2. WebSockets: gated like pages (session or open path), Origin must be one of your names (cross-site
     WebSocket hijacking), message size/rate/idle limits, open connections capped per session and per address,
     closed on session expiry or ban. The slowloris guard releases its timer and per-IP slot on upgrade
     (otherwise every WebSocket died after HEADER_TIMEOUT and each one leaked a connection slot).
  3. Browser-driving bots / AI agents: browsers announcing automation (WebDriver, headless) get no session
     (ALLOW_AUTOMATION=true to allow); page loads are paced per session (SESSION_NAV_MAX/min, sliding window);
     after SESSION_NAV_BUDGET pages the session is revoked and must pass the check again.
  4. Going around the gateway: UPSTREAM_UNIX_SOCKET (an app on a socket file is unreachable from any network);
     a startup warning when UPSTREAM_URL resolves to a public address; app-side X-Fortress-Auth snippets.
  5. Found while attacking: WebSocket handshake headers to the app were mangled (bytes names), so the app saw
     neither the client address nor the shared secret. Fixed and covered by X03.
  What no code can promise: an agent that hides its automation and browses at human speed looks like a
  person (it still pays proof-of-work, pacing and bans); bandwidth floods need your host's network or a CDN.

Gateway mode (v13): protect ANY web app, in any language, without changing it.
    export UPSTREAM_URL=http://127.0.0.1:3000   # your app; make it reachable ONLY through Fortress
  Every request passes the gate first. A visitor without a session gets a short "checking your browser" page
  (proof-of-work), then continues to your app. The gate's own endpoints move to /.fortress/.
  Toward your app: X-Forwarded-For/X-Real-IP are the verified client address (any client-sent copy, Forwarded,
  True-Client-IP, X-Original-URL, X-HTTP-Method-Override and other spoofable headers are removed); the gate's
  cookie is never forwarded; X-Fortress-Verified says whether the visitor holds a session; with GATEWAY_SECRET
  set, X-Fortress-Auth carries it so your app can reject anything that did not come through Fortress.
  From your app: Server/X-Powered-By removed, the gate's cookie can't be overwritten, shared caching is made
  private (a CDN must not hand gated pages to unverified visitors), nosniff/referrer/frame defaults added if
  missing; your app's own CSP and headers are kept.
  Cross-site non-GET requests are refused (CSRF protection for your app); open paths (GATEWAY_OPEN_PATHS) let
  webhooks and public APIs through without a session but with every other check, and only for plain paths
  (no encoding, dot segments, ';' or '\\'), so the path your app routes is the path the gate checked.
  Settings: GATEWAY_SECRET, GATEWAY_OPEN_PATHS, GATEWAY_METHODS, GATEWAY_MAX_BODY_BYTES (10 MB),
  GATEWAY_TIMEOUT (60 s), HONEYPOTS. Sessions last 8 h and allow 1200 requests/min in gateway mode.
  Tested by 36 W-series attacks against a recording stand-in app (attacks/echo_upstream.py).
  Also in v13: the per-session rate limit is a sliding window (a fixed minute allowed a double burst).
  HTTP/2 to the app is not used (HTTP/1.1 only, which also rules out h2 smuggling toward the app).

Fixes in v12 (vs v11), found by the I-series attacks (proxies that put Cloudflare in front, e.g. Render):
  1. Shared-identity lock-out: when the host's proxy appends a Cloudflare edge address to X-Forwarded-For,
     that edge was taken as the visitor. One attacker could get every visitor on the same edge banned or
     rate limited. Now, only when the hop our proxy saw is inside Cloudflare's ranges, the app uses the
     single CF-Connecting-IP header Cloudflare sets. A direct client can't fake a Cloudflare source address,
     so spoofed CF-Connecting-IP / XFF values are ignored; duplicate headers are refused.
  2. Requests sent through Cloudflare Workers carry a Cloudflare address in CF-Connecting-IP; it is used
     as their identity and banned like any other (exempting it let Worker-routed attackers dodge bans).
  3. The first proxied request logs one "client-ip check" line (hop types only), so a deployment can
     confirm in its logs that visitors are told apart.

Fixes in v11 (vs v10): the former "known limits", attacked and closed where code can close them:
  1. Botnet slowloris: under connection pressure (80% of --limit-concurrency) each new connection evicts the
     oldest connection still waiting for a request head. Idle/trickling sockets from ANY number of IPs can no
     longer starve visitors; in-progress requests are never evicted. (Tested: 1000 sockets from 100 IPs.)
  2. Per-process state: the default store is now SQLite (shared by all workers, survives restarts); memory is
     opt-in for single-worker use. Concurrent worker start-up on a fresh database no longer crashes a worker.
  3. Real logout: POST /security/logout revokes the session server-side until it expires (CSRF-protected);
     revoked cookies are anonymous everywhere, including /security/csrf.
  4. Dev-mode cookie planting: COOKIE_SECURE=false now refuses to start unless every allowed host is an IP
     address or localhost (no sibling subdomains exist there).
  5. Wrongful bans (e.g. old browsers framed by hostile pages): a banned IP can load the page and re-verify
     with an 8x harder proof-of-work (APPEAL_MAX per hour). Scanners gain little: each appeal session dies on
     its first offence. A challenge issued before a ban asks for a retry instead of adding a strike.
  6. Assurance: dependencies pinned to versions audited with pip-audit (0 known vulnerabilities); bandit
     reports 0 issues; property-based fuzzing of every parser (tests/test_fuzz.py) and live-server fuzzing
     (Z attacks); a self-check reports loudly if uvicorn internals change.
  Still outside any application's reach: volumetric floods (bandwidth/SYN) need your host's network or a CDN,
  and passing tests is evidence, not proof.

Security fixes in v10 (vs v9), found by attacks/run_attacks.py (322 attacks, all defended):
  1. Slowloris / connection exhaustion: uvicorn never closed connections that sent nothing, so ~200 idle
     sockets filled --limit-concurrency and every visitor got 503. GuardedH11Protocol (use --http, above)
     closes connections without a complete request head after HEADER_TIMEOUT s (also between keep-alive
     requests) and caps open connections per client IP / IPv6 /64 (CONN_PER_IP_MAX; proxies exempt).
  2. Slow body: a request declaring a body and never sending it held a worker forever; now 408 after
     BODY_TIMEOUT s without data.
  3. Oversized request heads: the HTTP parser only enforces its size limit while data is still arriving, so a
     single burst slipped through. URLs > 8 KB get 414, headers > 16 KB get 431.
  4. Log flooding: a malformed chunked body raced the gate's rejection and logged a full traceback per request.
  5. Note text also rejects C1 control characters and Unicode line/paragraph separators.
  6. Invisible bidi characters were embedded literally in this source file (in the regex meant to block them):
     replaced with escapes, and a test now fails if any source file contains invisible characters.
  7. Client-IP and header parsing moved inside the gate's error guard.

Security fixes in v9 (vs v8):
  1. Old-browser lock-out: browsers without Sec-Fetch headers could still be made (by any page, via a
     text/plain POST or a <script src=/security/challenge>) to burn the visitor's auth limiter. Method,
     length and content-type are now checked before ANY counter moves, and only real verify POSTs (JSON,
     impossible cross-site without CORS) count toward the auth limit.
  2. Old-browser bans: such pages could also trigger honeypot/no-clearance strikes. When Sec-Fetch is
     missing, an Origin/Referer naming a foreign host now marks the request as forced (never banned).
  3. Proxy-wide bans: if a trusted proxy forgets X-Forwarded-For, every visitor shares the proxy's IP, and
     one offence banned them all. Offences are never counted against a trusted proxy address (logged instead).
  4. Notes CPU DoS: every insert into a full table ran COUNT(*) + GROUP BY over all notes under a global
     lock. Per-owner counts and a running total make quota checks and eviction index lookups.
  5. Counter reset by flooding: the memory store's eviction wiped ALL rate/strike counters whenever it got
     full, so fresh keys (e.g. rotating IPv6 /64s) reset everyone's limits. Eviction now removes only what
     it must, nearest-expiry counters first; strikes join bans/replay marks as protected.
  6. SQLite store crash: purging inside incr could delete the row just written, raising on read (-> 503s).
  7. Strict JSON: bodies must be objects; integers are length-capped (quadratic int parsing on Python
     < 3.11) and NaN/Infinity rejected; field types are checked instead of str()-coerced.
  8. Host-header redirects: automatic trailing-slash redirects (built from Host) are disabled.
  9. ALLOWED_HOSTS is now required (set '*' to opt out explicitly); invalid TRUSTED_PROXIES exit cleanly.
 10. The body-size limit can no longer be swallowed by a route's `except Exception` (now always 413).

SECURITY NOTES (known limits, by design):
  - Browsers with no Sec-Fetch headers AND no Referer (page set referrerpolicy=no-referrer) can't be told
    apart from direct visits; a hostile page can still earn such visitors' IP strikes. Users WITH a valid
    session keep working even if their IP is banned. All browsers since ~2023 send Sec-Fetch.
  - STORE=memory is per-process: with --workers > 1 use STORE=sqlite (one host) or redis (many hosts).
  - COOKIE_SECURE=false is for local HTTP dev only: without the __Host- prefix a sibling subdomain can
    plant its own session cookie in a visitor's browser.
  - Sessions are stateless signed tokens (no server-side logout); keep SESSION_TTL short. Rotate
    SERVER_SECRET to invalidate every session at once.
  - Proof-of-work raises the cost of automation; it does not stop a determined, well-funded bot farm.
  - Key rotation (SERVER_SECRET_OLD) keeps retired keys valid for verification. A retired key can still forge
    cookies, so remove it as soon as the sessions it signed have expired (SESSION_TTL), and keep it as strong as
    the primary. account_name hashing (login locks) uses only the primary key: a rotation resets the 30-day
    "known places" memory, which only means a device may be asked to sign in again, never a weaker lock.
  - Breached-password screening only sees passwords a visitor SETS on a REGISTER_PATHS path, and only what it can
    parse the same way a lenient backend does; a body it cannot parse is forwarded (the app rejects it). It is a
    screen on new passwords, not a check on every login, and with BREACH_FAIL_OPEN an HIBP outage lets sign-up
    through. It does not replace your app's own password hashing and storage.
  - The TOTP second factor is a gate-level step-up with operator-held secrets (no per-user enrolment/recovery/
    rate-of-issue management): it is best for a fixed set of operators in front of an internal app, not a
    consumer sign-up flow. A stolen, still-valid session cookie plus a stolen MFA cookie would still pass; keep
    TOTP_TTL short. It is TOTP, not phishing-resistant WebAuthn.
  - The audit hash chain is per process and detects tampering after the fact; it is not real-time prevention, and
    an attacker who can delete the whole file (and its out-of-band copy) removes the evidence. Ship the lines off
    the host (or append-only storage) for that. The chain key is derived from the signing keyring and verified
    against all of it, so rotating SERVER_SECRET keeps old entries verifiable while the old value stays in
    SERVER_SECRET_OLD; once a key is dropped entirely, the segment it signed can no longer be verified.
  - A TOTP-protected path (TOTP_PATHS) always requires the second factor: it is never served as an open path,
    with an API key, or to an allowlisted IP. So do not expect machine clients (API keys, webhooks) to reach a
    path you put under TOTP -- MFA is for people. Put automated access on separate, non-TOTP paths.
  - The JA4H fingerprint is a signal for your app/SIEM, not an enforcement control here; do not treat its
    presence as authentication.
  - Across several workers/replicas, a ban or revocation is not instant everywhere. Each worker keeps a 30 s
    in-process BAN_CACHE and re-reads the admin allow/block lists every ~5 s, so the worst-case window between
    a ban (or list change) and every worker enforcing it is about those intervals; the shared store (SqliteStore
    one host, RedisStore many) is still the source of truth, so a worker with no cached copy checks it directly.
    Replay protection and strike/ban COUNTERS live in the store, so they are consistent across workers at once;
    only the local caches lag. Size SESSION_TTL and BAN_TTL with that window in mind.
  - /healthz is liveness (the process is up) and always 200 -- do not gate it on dependencies, or a store blip
    makes an orchestrator kill healthy pods. /readyz is readiness: 200 only when the security store answers
    within STORE_TIMEOUT, else 503, so a load balancer drains an instance whose store is down without killing it.

Security fixes in v8 (vs v7):
  1. Victim lock-out via hostile pages: a cross-site POST to /security/verify (text/plain, no CORS
     needed) incremented the visitor's auth-rate counter before being refused with 415, so any web
     page could stop its visitors from ever verifying. Cross-site/same-site POSTs are now refused
     before any counter is touched, and forced requests never count against the auth limiter.
  2. Same-site session abuse: SameSite=Strict cookies are still sent by sibling-subdomain pages, so
     such a page could burn a visitor's per-session rate limit. Requests a hostile page could have
     forced are now never authenticated by the session cookie, and never count against it.
  3. Note deletion by other users: when the notes table was full, a user already AT their own quota
     still triggered eviction of someone else's oldest note, and the insert then failed. The owner's
     quota is now checked first; ties evict the NEWEST owner (cheap throwaway sessions), not
     established users.
  4. CPU exhaustion (MemoryStore): once bans/replay marks alone exceeded MAX, every request rescanned
     the entire store (O(n) per request). Eviction is now bounded (hysteresis + capped retention),
     and also runs on set(), not just incr(). SqliteStore gets the same hard cap.
  5. HMAC/compare encoding used errors="ignore", silently dropping lone surrogates (possible from
     JSON "\\udcXX" escapes). That can shift the length-prefixed field boundaries and make two
     different inputs share one MAC. Encoding is now lossless (surrogatepass).
  6. X-Forwarded-For: only the LAST header line was read; multiple lines are now joined per RFC 9110
     before taking the rightmost untrusted hop.
  7. Fail-closed on store outage in /security/verify (replay protection) and the honey field: a
     backend failure there produced an unhandled 500; it is now a clean 503 / ignored strike.
  8. Config validation: RATE_LIMIT_WINDOW=0, POW bits outside a sane range, etc. crashed every
     request or disabled proof-of-work; values are now range-checked at startup.
  9. SQLite files: permissions are forced to 0600 even if the file already existed, symlinks are
     refused, and a FORTRESS_DATA_DIR owned by someone else is rejected instead of chmod'ed.
 10. HSTS is only sent when COOKIE_SECURE is on (it could pin a dev host to HTTPS); challenge input
     length is capped before any hashing.
"""
# The code lives in the fortress/ package (config, observability, stores, acl, feeds, networks, apikeys, helpers,
# crawlers, login, gateway, admin_api, middleware, protocol, routes). This module stays the entry point and re-exports every name, so
# `uvicorn fortress_app:app --http fortress_app:GuardedH11Protocol` and `import fortress_app` keep working.
# To replace something at runtime (tests), patch it in the fortress module that uses it, not here.
from fortress import (acl, admin_api, apikeys, config, crawlers, dpop, feeds, gateway, helpers, login,  # noqa: F401
                      middleware, networks, observability, protocol, routes, stores)

MODULES = (config, observability, stores, acl, feeds, networks, apikeys, helpers, crawlers, login, gateway, admin_api,
           middleware, protocol, routes)
for _m in MODULES:
    globals().update({k: v for k, v in vars(_m).items() if not k.startswith("__")})
del _m
app = routes.app
