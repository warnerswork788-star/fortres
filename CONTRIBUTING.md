# Contributing to Fortress

## Ground rules

- **Branch, never commit to `main`.** Open a pull request; `main` should require a PR + an approving review
  (see `.github/CODEOWNERS`).
- **Everything ships behind a default-off flag.** A new capability must not change behavior for an existing
  deployment unless the operator opts in.
- **Security controls fail closed; best-effort telemetry fails open** — and say which a change is.
- Treat all request input as untrusted; never log or export secrets/PII (use `fortress/redact.py`).

## Running the checks locally

```bash
pip install -r requirements.txt
ruff check --select E9,F,B .                 # lint
bandit -q -r fortress_app.py fortress_main.py fortress/ tools/ integrations/   # security lint
SERVER_SECRET=dev-secret-0123456789abcdef0123456789 TEST_STORE=memory python -m pytest -q
```

CI additionally runs the suite against the sqlite and redis stores, an attack suite, coverage, a fuzz pass, and
builds the Helm chart, the image and the packages. The gating checks are: `static`, `unit (3.11, memory)`,
`attacks (memory)`, `coverage`, `helm`, `docker`, `packages`. (The `kind (*)` and `macos-*` legs are
non-gating — hosted runner availability varies.)

## Tests are the bar

Fortress leans hard on automated assurance — property-based and stateful fuzzing (Hypothesis), mutation testing,
cross-server parity oracles, and an attack suite. A change to gate/auth/policy/crypto behavior should come with
tests that would fail without it, including the adversarial/negative cases.

## Commits & releases

- Keep commits focused; write what changed and why. Don't put model/tool identifiers in commits, PRs or code.
- Cutting a release: follow `RELEASING.md` (tag from the tip of `main`; the `release-guard` check enforces it).

## Where to read next

- `docs/THREAT_MODEL.md` — what Fortress defends and its limits.
- `SECURITY.md` — reporting a vulnerability.
- `fortress_app.py` — the top-of-file documentation is the architectural tour.
