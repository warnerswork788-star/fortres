# SIEM export

Fortress already logs structured security events (JSON logs, Prometheus metrics, alert webhooks, a tamper-evident
audit chain). SIEM export makes it a **first-class sensor for a SOC**: the same events are shipped to a central
SIEM / log pipeline over **syslog**, formatted as **CEF** (ArcSight/most SIEMs), **RFC5424** syslog, or **JSON**.

**Off by default.** Enable by setting `SIEM_SYSLOG=host:port`.

## Guarantees

Shipping is **best-effort and never in the request path.** `emit()` only drops a formatted line on a bounded
in-memory queue (10k); a daemon thread drains it and does the socket I/O (reconnecting TCP as needed). A dead,
slow, or unreachable collector therefore **drops events (counted) but never blocks a request or raises** — the
same discipline as the alert webhook. Security decisions are never delayed on log shipping.

## Enable it

```bash
export SIEM_SYSLOG=siem.internal:514     # host:port of your syslog collector (setting it turns export on)
export SIEM_FORMAT=cef                     # cef | rfc5424 | json   (default cef)
export SIEM_PROTO=udp                      # udp | tcp              (default udp)
export SIEM_FACILITY=16                    # syslog facility, local0=16 (default)
```

Point it at your SIEM's syslog input (Splunk HEC-over-syslog, Elastic/Logstash syslog, Sentinel via the Azure
Monitor agent, Graylog, rsyslog, etc.). No extra dependency — syslog export uses only the standard library.

## Formats

- **CEF:** `CEF:0|Fortress|gateway|1|<event-type>|<message>|<severity 0-10>|key=val …` — header fields escape
  `\` then `|` (the CEF spec's order), extensions escape `\` and `=`, and newlines are scrubbed, so request data
  can't break out of a field. (v31 escaped only `|` in the header, so a request path containing `\|` could forge
  the Severity field. Fixed in v32.)
- **RFC5424:** a syslog line `<PRI>1 <ts> <host> fortress - - - <event-type> <message> key=val …`. A value that
  holds whitespace, `=`, `"` or `\` is written as a JSON-quoted string (`path="/x y"`), so it can't add a forged
  `key=value` field. (Unquoted in v31.)
- **JSON:** the full event object as the syslog MSG (`{"type":…,"msg":…,"level":…, …fields}`).

All three are wrapped with a proper syslog PRI header (`SIEM_FACILITY` + severity derived from the event level).

## What gets shipped

Every call to Fortress's internal `security_event()` — bad challenges, bans, auth/rate limits, policy denials,
store/upstream outages, admin actions, and so on — i.e. the same stream that feeds the logs and the audit chain.
`selfcheck` reports `siem: on|off` so the self-repair system is aware of the exporter; `siem.dropped()` counts
events shed under queue pressure.

## Limits (honest)

- Transport is syslog (UDP/TCP). **TLS syslog and OTLP/OpenTelemetry** exporters are a later step; for now, run
  TCP syslog over a trusted network segment or a local forwarding agent that adds TLS.
- Delivery is at-most-once (best-effort): the audit log remains the durable, tamper-evident record of record.

## Secret / PII redaction (log contracts)

A log pipeline is a copy of your traffic, so Fortress **scrubs secrets and PII out of everything it emits** —
SIEM events, OpenTelemetry spans, structured logs, and Slack alerts — **on by default**. See `fortress/redact.py`.

Two kinds of leak are masked:

- **Sensitive field keys** — any field whose name ends in `authorization`, `cookie`/`set-cookie`, `token`,
  `access_token`/`refresh_token`/`id_token`, `password`, `secret`/`client_secret`, `api_key`, `jsessionid`,
  `otp`, `credential`, … has its **value** replaced with `***`. Ordinary fields (`ip`, `status_code`, `sid` —
  already a hash, `reason`, `rule`) are kept.
- **Secret-bearing patterns inside strings** (request paths, query strings, messages) — `token=…`, `code=…`,
  `access_token=…`, `client_secret=…`, `password=…`, `apikey=…`, `Bearer …`/`Basic …`, `;jsessionid=…` — have
  just the **secret** masked, leaving the rest for debugging: `/reset?token=***&uid=7`.

Config: `LOG_REDACT=0` disables it (locked-down dev only); `LOG_REDACT_EXTRA=field1,field2` adds extra
field-name substrings to treat as sensitive. `selfcheck` reports `log_redaction`.

**Honest scope.** This is deterministic key/pattern redaction, not a general ML PII classifier. It targets the
credentials and tokens that actually flow through a gateway (auth headers, cookies, OAuth/reset tokens in URLs).
Free-form PII in an arbitrary request body is out of scope — Fortress does not log request bodies. Add any
app-specific field names via `LOG_REDACT_EXTRA`.
