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

**In CI:** the `static` job builds and verifies a bundle on every push, so a doc that drifts from its signed hash
breaks the build. **At release:** generate the bundle with the image digest and attach it to the release
(`gh release upload <tag> evidence.json`) alongside the signed image — auditors get a single, machine-checkable
file that pins the controls map and threat model to the exact commit and image they were reviewed against.

**Honest scope:** this binds *your own* artifacts together and makes drift detectable; it is not a third-party
attestation. The SBOM/SLSA provenance and the cosign signature are the externally-verifiable pieces (produced by
the release workflow); the control/evidence docs are self-authored and still require an independent audit to
become a certification (see `docs/GATE0.md`).
