# Reporting a security problem

Fortress is a security layer, so a flaw in it can expose every system that relies on it. If you find a way past
it, or a way to make it lock out real visitors, please tell us privately first.

## How to report

Use GitHub's private vulnerability reporting: the **Security** tab of this repository → **Report a vulnerability**.
Only the maintainers can see the report. Please don't open a public issue or pull request for it.

Helpful to include:

- what you could do (reach the app without a check, forge a session, get someone else banned, crash it...);
- the mode you used (gateway, forward-auth with which proxy, or which drop-in middleware) and its settings,
  with secret values removed;
- the requests that show it, or a script. A failing test or a new attack for `attacks/run_attacks.py` is ideal.

## What happens next

- We aim to confirm we received it within 3 working days, and to tell you within 10 whether we can reproduce it.
- A confirmed problem gets a fix, a test or attack that fails without the fix, and a new release. The release
  notes credit you unless you ask us not to.
- Please give us 90 days, or until a fix is released if that's sooner, before publishing details.

## Scope

In scope: everything in this repository (the gateway and forward-auth modes, the drop-in middleware in
`integrations/`, the Helm chart, the example configs and the Docker image).

Out of scope: flaws in the app Fortress protects; attacks that need the secrets Fortress is configured with
(`SERVER_SECRET`, `GATEWAY_SECRET`, `ADMIN_TOKEN`); and pure volume (traffic large enough to fill the network
link in front of Fortress, which needs DDoS protection upstream). Known limits are listed under "SECURITY
NOTES" in `fortress_app.py`.

## Supported versions

Fixes go into the latest release. Use the newest signed image or the code on `main`.
