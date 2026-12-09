# Vendored Istio Helm charts (optional, for CI resilience)

The `kind (istio)` CI job installs Istio from three Helm chart tarballs. By default it downloads
them from Istio's release bucket (`istio-release.storage.googleapis.com`). That bucket occasionally
rate-limits GitHub's runner IPs (HTTP 403), which can fail the job even though nothing in this repo
changed.

If the exact tarballs are committed **here**, CI installs from them instead and never touches the
network for the charts — so a bucket outage can't break the job. The workflow checks each tarball
against the same `ISTIO_*_SHA256` digests pinned in `.github/workflows/ci.yml`, so a vendored file
can never differ from the published chart.

## How to add / refresh them

From any machine with normal internet access, for the `ISTIO` version pinned in `ci.yml`
(currently `1.30.9`):

```bash
V=1.30.9
cd ci/istio-charts
for c in base istiod gateway; do
  curl -fsSLO "https://istio-release.storage.googleapis.com/charts/$c-$V.tgz"
done
# sanity-check against the digests in .github/workflows/ci.yml (ISTIO_*_SHA256):
sha256sum *-$V.tgz
git add base-$V.tgz istiod-$V.tgz gateway-$V.tgz
git commit -m "ci: vendor istio $V charts"
```

When you bump `ISTIO` in `ci.yml`, update its `ISTIO_*_SHA256` pins and re-vendor the matching
tarballs (or delete the old ones — with no vendored files CI simply falls back to the bucket).
