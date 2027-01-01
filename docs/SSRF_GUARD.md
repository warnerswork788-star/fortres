# SSRF guard: standalone library + screening sidecar

Fortress's outbound-destination screening — the thing that stops a URL from reaching `169.254.169.254` or another
internal address — is available **on its own**, so you can protect any app's egress, not just traffic through the
gateway.

## The library (`fortress.ssrfguard`)

Dependency-free (standard library only) and importable without any Fortress configuration:

```python
from fortress.ssrfguard import check, EgressBlocked

ok, why = check(user_supplied_url)                 # refuse cloud-metadata / link-local, etc.
if not ok:
    raise ValueError(f"refused: {why}")

ok, why = check(url, allow=["api.acme.com", "10.0.0.0/8"])   # and require an allowlist match
```

`check(url, allow=())` returns `(ok, reason)`. It **always refuses** (regardless of `allow`):

- `169.254.0.0/16` (incl. the `169.254.169.254` cloud-metadata IP), `fe80::/10`, AWS IMDS-over-IPv6 `fd00:ec2::/32`;
- the hostnames `metadata` and `metadata.google.internal` (case- and trailing-dot-insensitive);
- IPv4-mapped (`::ffff:169.254.169.254`), 6to4, NAT64 (`64:ff9b::169.254.169.254`) and integer (`2852039166`)
  spellings of any of the above — it resolves the host and checks **every** answer.

With an `allow` list the destination must additionally match a listed hostname or CIDR. Other helpers:
`blocked_ip(ip)`, `resolve(host)`, `decide(host, ips, allow_hosts, allow_nets)`.

This is the exact logic the gateway uses (`fortress/egress.py` now binds it to `EGRESS_ALLOW`), so the gateway and
anything else using the library screen identically.

> Best-effort hardening at request time — not a replacement for host network-egress rules, which remain the
> authoritative control.

## The sidecar (`fortress egress-proxy`)

A tiny forward proxy that screens every destination through the library **before** opening a socket. Point any
client's proxy settings at it — no code changes in the client:

```bash
fortress egress-proxy --host 127.0.0.1 --port 8088 --allow api.acme.com,10.0.0.0/8

HTTPS_PROXY=http://127.0.0.1:8088 curl https://example.com/          # allowed -> tunneled
HTTPS_PROXY=http://127.0.0.1:8088 curl https://169.254.169.254/      # 403 Forbidden (egress), never connects
```

- **HTTPS** is screened and tunneled via `CONNECT`; **plain HTTP** (absolute-form) is screened and forwarded.
- `--allow` defaults to the `EGRESS_ALLOW` environment variable; with neither, only the always-blocked set is
  refused.
- It screens *destinations*; it is not an authenticating proxy. Bind it to localhost or an internal interface,
  beside the workload it protects (a classic sidecar).
