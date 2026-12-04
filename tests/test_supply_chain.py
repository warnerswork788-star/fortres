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
    c = yaml.safe_load(open(os.path.join(ROOT, "docker-compose.example.yml")))["services"]
    assert all(str(p).startswith("127.0.0.1:") for p in c["fortress"]["ports"])
    assert "ports" not in c["app"]
    assert ":?" in c["fortress"]["environment"]["GATEWAY_SECRET"]
