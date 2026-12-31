"""Reproducible, signed compliance evidence bundle.

Binds Fortress's compliance claims to the actual artifacts so the docs can't silently drift from the code: it
records the git commit, the SHA-256 of the controls map / SOC 2 evidence / threat model / readiness docs and the
dependency lockfile, references the release image's SBOM + SLSA provenance (buildkit in-toto attestations), and
signs the whole bundle (HMAC-SHA256). Verification recomputes every hash and the signature, so a changed doc or a
forged bundle is caught.

    python -m tools.evidence_bundle build  [--out evidence.json] [--image REF]
    python -m tools.evidence_bundle verify evidence.json      # an EARLIER bundle (e.g. a release's) vs this tree
    python -m tools.evidence_bundle check                     # drift: control docs vs the committed baseline
    python -m tools.evidence_bundle baseline [--write]        # accept the current control docs as the baseline

`check` is the CI drift gate: docs/evidence-baseline.json pins the hash of every control doc, so editing one
fails CI until someone deliberately reviews it and re-baselines (`baseline --write`) in the same change. (A
build-then-verify of the same tree can never fail, so it is not a drift check; `verify` is for a bundle that was
built earlier.)

Signing key: EVIDENCE_SIGNING_KEY, else SERVER_SECRET; if neither is set the bundle is written unsigned and
verify says so. Stdlib only (runs in a minimal CI step). Exit 0 ok; 2 usage; 4 verification failed.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import subprocess  # nosec B404 - fixed-arg git calls
import sys

_EVIDENCE_FILES = ["docs/CONTROLS_MAP.md", "docs/SOC2_EVIDENCE.md", "docs/THREAT_MODEL.md",
                   "docs/READINESS.md", "docs/GATE0.md", "requirements.lock"]


# The drift baseline covers the compliance/control documents (not requirements.lock: dependency bumps are already
# reviewed on their own, and the lockfile hash stays in the signed release bundle).
_BASELINE = "docs/evidence-baseline.json"
_BASELINE_FILES = [f for f in _EVIDENCE_FILES if f != "requirements.lock"] + ["docs/assumptions.json"]


def _sha256(path):
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return None


def _git(*args):
    try:
        return subprocess.check_output(["git", *args], text=True).strip()  # nosec B603 B607
    except Exception:       # noqa: BLE001
        return ""


def _signing_key():
    return os.environ.get("EVIDENCE_SIGNING_KEY") or os.environ.get("SERVER_SECRET") or ""


def _canonical(bundle):
    # everything except the signature block, canonicalised
    body = {k: v for k, v in bundle.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def build(root=".", image=None):
    files = []
    for rel in _EVIDENCE_FILES:
        d = _sha256(os.path.join(root, rel))
        files.append({"path": rel, "sha256": d, "present": d is not None})
    bundle = {
        "schema": "fortress-evidence/1",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git": {"commit": _git("rev-parse", "HEAD"), "branch": _git("rev-parse", "--abbrev-ref", "HEAD")},
        "evidence_files": files,
        "attestations": {
            "image": image or os.environ.get("FORTRESS_IMAGE", ""),
            "sbom": "buildkit in-toto attestation attached to the image (docker buildx imagetools inspect)",
            "slsa_provenance": "buildkit in-toto provenance mode=max attached to the image",
            "signed_with": "cosign keyless (release workflow OIDC identity)",
        },
    }
    key = _signing_key()
    if key:
        bundle["signature"] = {"alg": "HMAC-SHA256",
                               "value": hmac.new(key.encode(), _canonical(bundle), hashlib.sha256).hexdigest()}
    else:
        bundle["signature"] = {"alg": "none", "value": ""}
    return bundle


def verify(bundle, root="."):
    """Recompute file hashes and the signature. Returns (ok, problems)."""
    problems = []
    for f in bundle.get("evidence_files", []):
        if not f.get("present"):
            continue
        actual = _sha256(os.path.join(root, f["path"]))
        if actual != f.get("sha256"):
            problems.append("hash mismatch for %s (doc changed since the bundle was signed)" % f["path"])
    sig = bundle.get("signature", {})
    if sig.get("alg") == "HMAC-SHA256":
        key = _signing_key()
        if not key:
            problems.append("bundle is signed but no key is set to verify it")
        elif not hmac.compare_digest(
                hmac.new(key.encode(), _canonical(bundle), hashlib.sha256).hexdigest(), sig.get("value", "")):
            problems.append("signature does not verify (bundle was tampered with or signed with another key)")
    elif sig.get("alg") == "none":
        problems.append("bundle is UNSIGNED")
    return (not problems), problems


def current_hashes(root="."):
    return {rel: _sha256(os.path.join(root, rel)) for rel in _BASELINE_FILES}


def check(root="."):
    """Drift check: every control doc must still match the committed baseline. Returns (ok, problems)."""
    try:
        with open(os.path.join(root, _BASELINE), encoding="utf-8") as fh:
            base = json.load(fh)["files"]
    except (OSError, ValueError, KeyError) as e:
        return False, ["cannot read the evidence baseline %s (%s)" % (_BASELINE, e)]
    problems = []
    for rel, digest in current_hashes(root).items():
        if rel not in base:
            problems.append("%s is not in the baseline" % rel)
        elif base[rel] != digest:
            problems.append("%s changed since the evidence baseline was last reviewed" % rel)
    problems += ["%s is in the baseline but is no longer tracked" % rel for rel in base if rel not in _BASELINE_FILES]
    return (not problems), problems


def write_baseline(root="."):
    data = {"schema": "fortress-evidence-baseline/1",
            "note": "SHA-256 of each control doc as last reviewed. Regenerate deliberately with "
                    "`python -m tools.evidence_bundle baseline --write` in the same change that edits a doc.",
            "files": current_hashes(root)}
    with open(os.path.join(root, _BASELINE), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return data


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def main(argv):
    if argv and argv[0] in ("seal", "open"):
        import json as _json
        from fortress import envelope as _env
        if not _env.available():
            print("FAIL: cryptography not installed (pip install cryptography)")
            return 2
        try:
            if argv[0] == "seal":
                src = argv[1]
                pub = _read(argv[argv.index("--to") + 1])
                out = argv[argv.index("--out") + 1] if "--out" in argv else src + ".enc"
                blob = _env.seal(_read(src).encode("utf-8"), pub)
                with open(out, "w", encoding="utf-8") as fh:
                    _json.dump(blob, fh)
                print("sealed %s -> %s (%s; only the RSA private-key holder can open it)" % (src, out, blob["alg"]))
                return 0
            src = argv[1]
            pw = argv[argv.index("--password") + 1] if "--password" in argv else None
            priv = _read(argv[argv.index("--key") + 1])
            out = argv[argv.index("--out") + 1] if "--out" in argv else (src[:-4] if src.endswith(".enc") else src + ".dec")
            data = _env.open_(_json.load(open(src, encoding="utf-8")), _env.load_private_key(priv, pw))
            with open(out, "wb") as fh:
                fh.write(data)
            print("opened %s -> %s" % (src, out))
            return 0
        except (OSError, ValueError, IndexError, _env.EnvelopeError) as e:
            print("FAIL:", e)
            return 4
    if argv and argv[0] == "check":
        ok, problems = check()
        if ok:
            print("evidence baseline OK: %d control docs match their reviewed hashes" % len(_BASELINE_FILES))
            return 0
        for p in problems:
            print("FAIL:", p)
        print("If the change is intended, review it and run `python -m tools.evidence_bundle baseline --write`, "
              "then commit docs/evidence-baseline.json with it.")
        return 4
    if argv and argv[0] == "baseline":
        if "--write" in argv:
            write_baseline()
            print("wrote", _BASELINE)
        else:
            print(json.dumps(current_hashes(), indent=2, sort_keys=True))
        return 0
    if not argv or argv[0] not in ("build", "verify"):
        print(__doc__)
        return 2
    if argv[0] == "build":
        out = argv[argv.index("--out") + 1] if "--out" in argv else "evidence.json"
        image = argv[argv.index("--image") + 1] if "--image" in argv else None
        bundle = build(image=image)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(bundle, fh, indent=2)
        signed = bundle["signature"]["alg"] != "none"
        print("wrote %s (%d evidence files, commit %s, %s)"
              % (out, sum(1 for f in bundle["evidence_files"] if f["present"]),
                 bundle["git"]["commit"][:9] or "?", "signed" if signed else "UNSIGNED"))
        return 0
    with open(argv[1], encoding="utf-8") as fh:
        bundle = json.load(fh)
    ok, problems = verify(bundle)
    if ok:
        print("evidence bundle OK: all hashes match and the signature verifies")
        return 0
    for p in problems:
        print("FAIL:", p)
    return 4


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
