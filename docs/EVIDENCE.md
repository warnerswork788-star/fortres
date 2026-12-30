# Compliance evidence bundle

`tools/evidence_bundle.py` turns Fortress's compliance posture into a **signed, verifiable artifact** so the docs
can't silently drift from the code.

```
python -m tools.evidence_bundle build  --out evidence.json --image <release image@sha256:...>
python -m tools.evidence_bundle verify evidence.json
```

The bundle records: the **git commit + branch**; the **SHA-256** of `docs/CONTROLS_MAP.md`, `docs/SOC2_EVIDENCE.md`,
`docs/THREAT_MODEL.md`, `docs/READINESS.md`, `docs/GATE0.md` and `requirements.lock`; a reference to the release
image's **SBOM + SLSA provenance** (buildkit in-toto attestations, cosign-keyless-signed by the release workflow);
and an **HMAC-SHA256 signature** over all of it (`EVIDENCE_SIGNING_KEY`, else `SERVER_SECRET`). `verify` recomputes
every hash and the signature, so a changed control doc or a forged bundle fails.

**In CI (drift gate):** `docs/evidence-baseline.json` pins the reviewed SHA-256 of every control doc
(`CONTROLS_MAP`, `SOC2_EVIDENCE`, `THREAT_MODEL`, `READINESS`, `GATE0`, and the assumptions ledger). The `static`
job runs `python -m tools.evidence_bundle check` on every push, so **editing a control doc fails CI** until someone
reviews it and re-baselines in the same change (`python -m tools.evidence_bundle baseline --write`). The lockfile
is deliberately not in the drift baseline (dependency bumps are reviewed on their own) but stays in the signed
release bundle. *(v31 ran build-then-verify of the same tree here, which can never fail; corrected in v32.)*

**`verify`** is for a bundle built **earlier**, e.g. the one attached to a release: it shows whether the docs changed
since that release was signed.

**At release:** generate the bundle with the image digest and attach it to the release
(`gh release upload <tag> evidence.json`) alongside the signed image — auditors get a single, machine-checkable
file that pins the controls map and threat model to the exact commit and image they were reviewed against.

**Honest scope:** this binds *your own* artifacts together and makes drift detectable; it is not a third-party
attestation. The SBOM/SLSA provenance and the cosign signature are the externally-verifiable pieces (produced by
the release workflow); the control/evidence docs are self-authored and still require an independent audit to
become a certification (see `docs/GATE0.md`).
