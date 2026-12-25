"""Multi-tenancy (Gate 1): tenant config validation, host resolution, and -- the point of the feature -- proof
that two tenants are isolated in BOTH layers: the store key namespace and the signing crypto. A token minted for
one tenant must be useless for another, and one tenant's bans/limits/sessions must be invisible to another.
The feature is off unless a tenant is bound, so these bind tenants explicitly via tenancy.use()."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("FORTRESS_DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("ALLOWED_HOSTS", "a.example.com,b.example.com,127.0.0.1")
os.environ.setdefault("COOKIE_SECURE", "false")
os.environ.setdefault("TEST_STORE", "memory")
sys.path.insert(0, ROOT)

from fortress import tenancy  # noqa: E402
from fortress.helpers import _h, _h_valid  # noqa: E402
from fortress.stores import store  # noqa: E402

DOC = json.dumps([
    {"id": "acme", "hostnames": ["acme.example.com", "www.acme.example.com"],
     "upstream_url": "http://acme-app:3000", "secret": "acme-primary-secret-key-0123456789ab"},
    {"id": "globex", "hostnames": ["globex.example.com"],
     "secret": "globex-primary-secret-key-0123456789", "secret_old": ["globex-retired-secret-key-0123456789"]},
])


def _reg():
    by_id, by_host = tenancy._parse(DOC)
    return tenancy.Registry(by_id, by_host)


# ---- config validation -------------------------------------------------------------------------------------
def test_parse_accepts_valid_and_builds_indexes():
    by_id, by_host = tenancy._parse(DOC)
    assert set(by_id) == {"acme", "globex"}
    assert by_host["acme.example.com"].id == "acme"
    assert by_host["www.acme.example.com"].id == "acme"
    assert by_id["acme"].upstream_url == "http://acme-app:3000"
    assert len(by_id["globex"].secrets) == 2       # primary + retired
    assert by_id["acme"].prefix == "t:acme:"


@pytest.mark.parametrize("doc, needle", [
    ("[]", "non-empty"),
    ("{}", "non-empty"),
    (json.dumps([{"id": "a", "hostnames": ["h"], "secret": "x"}]), "32+"),
    (json.dumps([{"id": "a b", "hostnames": ["h"], "secret": "k" * 32}]), "id"),
    (json.dumps([{"id": "a", "hostnames": [], "secret": "k" * 32}]), "hostnames"),
    (json.dumps([{"id": "a", "hostnames": ["h"], "secret": "k" * 32},
                 {"id": "a", "hostnames": ["j"], "secret": "k" * 32}]), "duplicate"),
    (json.dumps([{"id": "a", "hostnames": ["dup"], "secret": "k" * 32},
                 {"id": "b", "hostnames": ["dup"], "secret": "k" * 32}]), "two tenants"),
    (json.dumps([{"id": "a", "hostnames": ["h"], "upstream_url": "http://x/?q=1", "secret": "k" * 32}]), "upstream"),
])
def test_parse_rejects_bad_config(doc, needle):
    with pytest.raises(ValueError) as e:
        tenancy._parse(doc)
    assert needle in str(e.value)


# ---- host resolution ---------------------------------------------------------------------------------------
def test_resolve_normalizes_host():
    r = _reg()
    assert r.resolve("ACME.example.com").id == "acme"          # case
    assert r.resolve("acme.example.com.").id == "acme"         # trailing dot
    assert r.resolve("globex.example.com:8443").id == "globex"  # port stripped
    assert r.resolve("unknown.example.com") is None
    assert r.resolve("") is None


# ---- store isolation ---------------------------------------------------------------------------------------
def test_store_keys_are_isolated_per_tenant():
    r = _reg()
    a, b = r.get("acme"), r.get("globex")

    async def go():
        # a ban set under tenant A is invisible to tenant B and to the unbound (global) namespace
        tok = tenancy.use(a)
        try:
            await store.set("ban:1.2.3.4", 60)
            assert await store.exists("ban:1.2.3.4") is True
            assert await store.incr("ctr", 60) == 1
            assert await store.incr("ctr", 60) == 2
        finally:
            tenancy.reset(tok)

        tok = tenancy.use(b)
        try:
            assert await store.exists("ban:1.2.3.4") is False   # B cannot see A's ban
            assert await store.incr("ctr", 60) == 1             # B's counter is its own
        finally:
            tenancy.reset(tok)

        assert await store.exists("ban:1.2.3.4") is False       # unbound cannot see A's ban either
        assert await store.incr("ctr", 60) == 1

    asyncio.run(go())


def test_multi_op_keys_are_namespaced():
    r = _reg()
    a, b = r.get("acme"), r.get("globex")

    async def go():
        tok = tenancy.use(a)
        try:
            await store.multi([("i", "rl:win", 60, 5)])
            assert (await store.multi([("g", "rl:win")]))[0] == 5
        finally:
            tenancy.reset(tok)
        tok = tenancy.use(b)
        try:
            assert (await store.multi([("g", "rl:win")]))[0] == 0   # B's view is empty
        finally:
            tenancy.reset(tok)
    asyncio.run(go())


# ---- crypto isolation --------------------------------------------------------------------------------------
def test_token_minted_for_one_tenant_is_invalid_for_another():
    r = _reg()
    a, b = r.get("acme"), r.get("globex")

    tok = tenancy.use(a)
    try:
        sig = _h("sess", "payload")
        assert _h_valid(sig, "sess", "payload") is True        # valid within A
    finally:
        tenancy.reset(tok)

    tok = tenancy.use(b)
    try:
        assert _h_valid(sig, "sess", "payload") is False       # NOT valid under B
    finally:
        tenancy.reset(tok)

    assert _h_valid(sig, "sess", "payload") is False           # NOT valid unbound (process keyring)

    tok = tenancy.use(a)
    try:
        assert _h_valid(sig, "sess", "payload") is True        # valid again back under A
    finally:
        tenancy.reset(tok)


def test_retired_tenant_key_still_verifies_within_that_tenant():
    # a token signed with globex's retired key must still verify for globex (rotation), but never for acme
    r = _reg()
    globex, acme = r.get("globex"), r.get("acme")
    from fortress.helpers import _mac
    old = globex.secrets[1]
    sig = _mac(old, "sess", "p")
    tok = tenancy.use(globex)
    try:
        assert _h_valid(sig, "sess", "p") is True
    finally:
        tenancy.reset(tok)
    tok = tenancy.use(acme)
    try:
        assert _h_valid(sig, "sess", "p") is False
    finally:
        tenancy.reset(tok)


# ---- getters + default-off ---------------------------------------------------------------------------------
def test_prefix_and_secrets_default_off():
    assert tenancy.current() is None
    assert tenancy.prefix() == ""
    assert tenancy.secrets() is None


# ---- the flag path, in a subprocess (config reads env once at import) --------------------------------------
def _run(env):
    e = dict(os.environ, **env)
    return subprocess.run([sys.executable, "-c",
        "from fortress import tenancy as t;"
        "print('N', len(t.registry.tenants));"
        "print('R', (t.registry.resolve('acme.example.com') or type('x',(),{'id':None})).id)"],
        cwd=ROOT, env=e, capture_output=True, text=True)


def test_multi_tenant_requires_tenants_file():
    out = _run({"MULTI_TENANT": "1", "TENANTS_FILE": ""})
    assert out.returncode != 0 and "TENANTS_FILE" in (out.stderr + out.stdout)


def test_multi_tenant_loads_file():
    f = os.path.join(tempfile.mkdtemp(), "tenants.json")
    with open(f, "w") as fh:
        fh.write(DOC)
    out = _run({"MULTI_TENANT": "1", "TENANTS_FILE": f})
    assert out.returncode == 0, out.stderr
    assert "N 2" in out.stdout and "R acme" in out.stdout


# ---- runtime mutation + serialization (control plane) ------------------------------------------------------
def test_to_dict_hides_secrets_unless_asked():
    t = _reg().get("globex")
    pub = t.to_dict()
    assert "secret" not in pub and "secret_old" not in pub
    assert pub["id"] == "globex" and "globex.example.com" in pub["hostnames"]
    full = t.to_dict(include_secrets=True)
    assert full["secret"] == "globex-primary-secret-key-0123456789"
    assert full["secret_old"] == ["globex-retired-secret-key-0123456789"]


def test_upsert_and_remove_change_resolution():
    r = _reg()
    assert r.resolve("new.example.com") is None
    r.upsert({"id": "newco", "hostnames": ["new.example.com"], "secret": "newco-signing-secret-0123456789abc"})
    assert r.resolve("new.example.com").id == "newco"
    # updating the same id can change its hostnames; the old one stops resolving
    r.upsert({"id": "newco", "hostnames": ["moved.example.com"], "secret": "newco-signing-secret-0123456789abc"})
    assert r.resolve("new.example.com") is None and r.resolve("moved.example.com").id == "newco"
    assert r.remove("newco").id == "newco"
    assert r.resolve("moved.example.com") is None and r.remove("newco") is None


def test_upsert_rejects_a_hostname_owned_by_another_tenant():
    r = _reg()
    with pytest.raises(ValueError, match="already used"):
        r.upsert({"id": "x", "hostnames": ["acme.example.com"], "secret": "x-signing-secret-0123456789abcdef"})
    assert r.get("x") is None and r.resolve("acme.example.com").id == "acme"   # unchanged


def test_save_round_trips_through_parse(tmp_path):
    r = _reg()
    r.upsert({"id": "zz", "hostnames": ["zz.example.com"], "secret": "zz-signing-secret-0123456789abcdef",
              "policy": {"quota_day": 10}})
    p = str(tmp_path / "t.json")
    r.save(p)
    by_id, _ = tenancy._parse(open(p).read())
    assert set(by_id) == {"acme", "globex", "zz"}
    assert by_id["zz"].policy == {"quota_day": 10}
