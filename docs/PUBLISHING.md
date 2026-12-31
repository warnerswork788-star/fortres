# Publishing the middleware clients and signed binaries

Fortress ships six drop-in middleware clients (Python, Node, PHP, Ruby, Go, Java) and a set of standalone
binaries. This page is the one-time setup to turn "copy the file" into "install from the registry", plus how
anyone verifies a downloaded binary. Nothing here changes how the gateway runs; it is release plumbing.

Two CI workflows do the work and are **safe to merge before any registry exists** — each publish job is gated on
a repository variable, so it simply does not run until you opt in:

- `.github/workflows/publish-packages.yml` — publishes on a `v*` tag.
- `.github/workflows/release-binaries.yml` — builds the binaries and now also emits a signed `SHA256SUMS`.

Set variables/secrets under **Settings → Secrets and variables → Actions**.

## Verifying a downloaded binary (for operators)

Every binary release produces a `fortress-checksums` artifact: `SHA256SUMS` and `SHA256SUMS.cosign.bundle`. The
checksums are signed with cosign **keyless** (Sigstore/Fulcio via GitHub OIDC) — no shared key to steal.

```sh
# 1) the checksums were signed by THIS repo's release workflow, not someone else
cosign verify-blob --bundle SHA256SUMS.cosign.bundle \
  --certificate-identity-regexp 'https://github.com/warnerswork788-star/fortres/.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
# 2) the binary you downloaded matches the signed checksums
sha256sum --check --ignore-missing SHA256SUMS
```

## PyPI — `fortres-middleware` (OIDC trusted publishing, no stored token)

1. Build once locally if you want a first manual release: `cd integrations && python -m build && twine upload dist/*`.
2. On PyPI: project **fortres-middleware** → *Publishing* → add a **trusted publisher**:
   owner `warnerswork788-star`, repo `fortres`, workflow `publish-packages.yml` (optionally an environment).
3. Set repo variable **`PUBLISH_PYPI=1`**.
4. Push a `v*` tag → the `pypi` job builds `integrations/` and publishes via OIDC. No API token is stored.

## npm — `fortres-middleware` (provenance)

1. Create an **automation** token for the package and add it as repo secret **`NPM_TOKEN`**.
2. Set repo variable **`PUBLISH_NPM=1`**.
3. Push a `v*` tag → `npm publish --provenance --access public` runs from `integrations/`, attaching a signed
   build-provenance attestation (consumers see the "Provenance" badge on npm).

## RubyGems — `fortres-middleware` (OIDC trusted publishing)

RubyGems supports OIDC trusted publishing; there is no job in `publish-packages.yml` yet (the publish action
isn't pinned here). Set it up, then add the job:

1. On RubyGems: gem **fortres-middleware** → *Trusted publishers* → GitHub Actions, repo
   `warnerswork788-star/fortres`, workflow `publish-packages.yml`.
2. Add a job that builds and pushes with OIDC (pin the action to a commit SHA you resolve with
   `git ls-remote https://github.com/rubygems/release-gem`):

```yaml
  rubygems:
    if: vars.PUBLISH_RUBYGEMS == '1'
    runs-on: ubuntu-24.04
    permissions: { id-token: write, contents: read }
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1   # v7.0.1
      - uses: ruby/setup-ruby@8a836efbcebe5de0fe86b48a775b7a31b5c70c93     # v1.277.0
        with: { ruby-version: "3.3" }
      - working-directory: integrations
        run: gem build fortres-middleware.gemspec
      - uses: rubygems/release-gem@<pinned-sha>   # resolve with git ls-remote
        with: { working-directory: integrations }
```

## Packagist — `warnerswork788-star/fortres` (webhook, no CI job)

Packagist pulls from the repo; there is nothing to publish from CI.

1. Submit the repo once at <https://packagist.org/packages/submit>.
2. Enable the GitHub hook (Packagist shows the exact webhook, or install the Packagist GitHub app) so each `v*`
   tag auto-updates the package. Consumers then `composer require warnerswork788-star/fortres`.

## Go — `github.com/warnerswork788-star/fortres/integrations/go` (just tag)

Go modules are fetched straight from the VCS tag via the module proxy — no registry, no CI.

```sh
go get github.com/warnerswork788-star/fortres/integrations/go@vN
```

Works as soon as the `vN` tag exists (the module lives in `integrations/go`, so the path includes it).

## Maven Central — Java client (manual, out of CI)

Maven Central (Sonatype Central Portal) requires a verified namespace and GPG-signed artifacts; this is a manual,
credentialed release we deliberately keep out of the tag workflow. Follow the Central Portal publishing guide with
`integrations/java/pom.xml`, or distribute the filter as a source drop-in (the README's copy-in instructions).

## Summary of what to set before the first published release

| Registry | Enable | Also need |
| --- | --- | --- |
| PyPI | `PUBLISH_PYPI=1` | trusted publisher configured |
| npm | `PUBLISH_NPM=1` | secret `NPM_TOKEN` |
| RubyGems | add the job + `PUBLISH_RUBYGEMS=1` | trusted publisher configured |
| Packagist | — | submit repo + webhook |
| Go | — | nothing (tag only) |
| Maven Central | — | manual, credentialed |
