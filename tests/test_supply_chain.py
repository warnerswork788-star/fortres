"""Supply-chain rules that must not quietly erode: everything the image installs is hash-pinned, the base image is
pinned by digest, and every GitHub Action is pinned to a full commit SHA."""
import glob
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _pins(path):
    out = {}
    for line in open(os.path.join(ROOT, path)):
        m = re.match(r"^([A-Za-z0-9_.\-]+)==([^\s;\\]+)", line)
        if m:
            out[_norm(m.group(1))] = m.group(2)
    return out


def test_lock_matches_requirements():
    req, lock = _pins("requirements.txt"), _pins("requirements.lock")
    assert req == lock, "requirements.lock is stale: regenerate it (see its header)"


def test_every_locked_package_has_hashes():
    text = open(os.path.join(ROOT, "requirements.lock")).read()
    blocks = re.split(r"\n(?=[A-Za-z0-9])", text.split("\n", 4)[-1])
    pkgs = [b for b in blocks if "==" in b]
    assert pkgs and all("--hash=sha256:" in b for b in pkgs)


def test_ai_tools_lock_hashed_and_in_step():
    ai, lock, app = _pins("requirements-ai.txt"), _pins("requirements-ai.lock"), _pins("requirements.txt")
    assert ai and all(lock.get(k) == v for k, v in ai.items()), "requirements-ai.lock is stale: regenerate it"
    shared = set(lock) & set(app)
    assert shared and all(lock[k] == app[k] for k in shared), "AI tools would change a version Fortress pins"
    text = open(os.path.join(ROOT, "requirements-ai.lock")).read()
    blocks = [b for b in re.split(r"\n(?=[A-Za-z0-9])", text) if "==" in b and not b.startswith("#")]
    assert blocks and all("--hash=sha256:" in b for b in blocks)


def test_docker_image_pinned():
    df = open(os.path.join(ROOT, "Dockerfile")).read()
    froms = re.findall(r"^FROM\s+(\S+)", df, re.M)
    assert froms and all(re.search(r"@sha256:[0-9a-f]{64}$", f) for f in froms), froms
    assert "--require-hashes" in df and "requirements.lock" in df


def test_actions_pinned_by_sha():
    uses = []
    for wf in glob.glob(os.path.join(ROOT, ".github", "workflows", "*.yml")):
        uses += re.findall(r"uses:\s*(\S+)", open(wf).read())
    assert uses
    bad = [u for u in uses if not u.startswith("./") and not re.search(r"@[0-9a-f]{40}$", u)]
    assert not bad, "actions must be pinned to a full commit SHA: %s" % bad


def test_every_deployment_installs_with_hashes():
    """The Docker image and the Render blueprint both install only hash-checked packages from the lock."""
    import yaml
    docker = open(os.path.join(ROOT, "Dockerfile")).read()
    assert re.search(r"pip install .*--require-hashes.*-r requirements\.lock", docker)
    for svc in yaml.safe_load(open(os.path.join(ROOT, "render.yaml")))["services"]:
        cmd = svc.get("buildCommand", "")
        assert "--require-hashes" in cmd and "requirements.lock" in cmd, "render.yaml installs without hashes: " + cmd


def test_compose_example_safe_when_copied():
    """People deploy examples as they are: Fortress's port stays on this machine, the app publishes none, and
    the shared secret is required."""
    import yaml
    for name in ("docker-compose.example.yml", "docker-compose.release.yml"):
        c = yaml.safe_load(open(os.path.join(ROOT, name)))["services"]
        assert all(str(p).startswith("127.0.0.1:") for p in c["fortress"]["ports"]), name
        assert "ports" not in c["app"], name
        for secret in ("SERVER_SECRET", "GATEWAY_SECRET"):
            assert ":?" in c["fortress"]["environment"][secret], (name, secret)


def test_release_compose_pins_signed_image():
    """The ready-made compose file runs the published image by digest (a tag can be re-pointed), the same one
    QUICKSTART.md tells people to verify, and the release builds it for both x86-64 and ARM."""
    import yaml
    image = yaml.safe_load(open(os.path.join(ROOT, "docker-compose.release.yml")))["services"]["fortress"]["image"]
    assert re.fullmatch(r"ghcr\.io/warnerswork788-star/fortres@sha256:[0-9a-f]{64}", image), image
    assert image in open(os.path.join(ROOT, "QUICKSTART.md")).read()
    release = open(os.path.join(ROOT, ".github/workflows/release.yml")).read()
    assert "platforms: linux/amd64,linux/arm64" in release


def test_packages_share_one_version_and_license():
    """The middleware packages for every language are released together: same version, same license."""
    import json
    import tomllib
    vers = {
        "python": tomllib.load(open(os.path.join(ROOT, "integrations/pyproject.toml"), "rb"))["project"]["version"],
        "node": json.load(open(os.path.join(ROOT, "integrations/package.json")))["version"],
        "ruby": re.search(r"s\.version = '([^']+)'",
                          open(os.path.join(ROOT, "integrations/fortres-middleware.gemspec")).read()).group(1),
        "java": re.search(r"<artifactId>fortres-middleware</artifactId>\s*<version>([^<]+)</version>",
                          open(os.path.join(ROOT, "integrations/java/pom.xml")).read()).group(1),
    }
    assert len(set(vers.values())) == 1, vers
    assert json.load(open(os.path.join(ROOT, "composer.json")))["license"] == "Apache-2.0"
    assert "Apache License" in open(os.path.join(ROOT, "LICENSE")).read()[:200]


def test_dockerfile_base_line_readable_by_patch_workflow():
    """release.yml and rebuild.yml read the base image name and digest from the FROM line with the same pattern;
    a different FROM layout would silently stop weekly security patches."""
    pattern = r"FROM (python:[0-9a-z.-]*)@(sha256:[0-9a-f]{64})"
    froms = [line for line in open(os.path.join(ROOT, "Dockerfile")) if line.startswith("FROM ")]
    assert len(froms) == 1 and re.fullmatch(pattern, froms[0].strip()), froms
    for wf in ("release.yml", "rebuild.yml"):
        text = open(os.path.join(ROOT, ".github/workflows", wf)).read()
        assert "org.opencontainers.image.base.digest=" in text, wf
