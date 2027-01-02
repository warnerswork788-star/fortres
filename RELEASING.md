# Releasing Fortress

Fortress ships as sequential `vN` tags. Pushing a `v*` tag triggers the signed-image release
(`release.yml`), the standalone binaries (`release-binaries.yml`), and the package publish (`publish-packages.yml`,
inert unless `PUBLISH_*` repo vars are set). The version the binary reports is resolved **from the tag** (the
`VERSION` file the binary build stamps, else `git describe`), so there is no code constant to bump — tagging is
the release.

## Checklist

1. **Land everything on `main` first.** Merge the release PR (the CHANGELOG `## Unreleased` → `## vN — <date>`
   relabel). Nothing should be release-worthy and unmerged.
2. **Confirm `main` is where you think it is:**
   ```bash
   git fetch origin main --tags
   git rev-parse origin/main            # the commit vN must point at
   ```
3. **Cut the tag from the tip of `main`** — never from an older commit, a PR branch, or a detached checkout:
   ```
   https://github.com/warnerswork788-star/fortres/releases/new?tag=vN&target=main&title=vN
   ```
   Using `target=main` tags the current tip of the default branch. Do **not** reuse a tag name that already
   exists (deleting a GitHub *release* does not delete the *tag*; the new-release form then reuses the old tag at
   its old commit — this is exactly how v34/v35/v36 drifted).
4. **Watch `release-guard`.** It runs on the tag push and fails loudly if the tag is not the tip of `main` — a red
   check there means you tagged the wrong commit: delete the tag **and** its release, then redo step 3.
5. **Verify after the build:** the release's `Release image` is green and the image carries
   `org.opencontainers.image.version=vN`; `fortress version` from the binary prints `Fortress vN`.

## If a tag landed on the wrong commit

Delete the release, then delete the tag so the name is free again:
```bash
git push origin :refs/tags/vN        # delete the remote tag
```
Then re-cut from `main` (step 3). The version-from-tag resolver means the rebuilt binary reports the right version
automatically once the tag is correct.

## Notes

- The macOS binary legs are best-effort (`soft: true`): GitHub's hosted macOS runners are scarce and a leg may sit
  queued or be cancelled. The image and the Linux/Windows binaries do not depend on macOS completing; if the macOS
  binaries are needed and a leg failed on infrastructure, re-run just those jobs from the run page once runners
  free up.
