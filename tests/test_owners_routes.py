"""Edges of the network-owner database and of the challenge/verify routes."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F, client, patch  # noqa: E402

import pytest  # noqa: E402

from fortress import networks as NW  # noqa: E402
from fortress import routes as FR  # noqa: E402


@pytest.mark.parametrize("value,want", [("1", {1}), ("AS4294967295", {4294967295}), ("as64500, 64501", {64500, 64501}),
                                        ("", set()), (" , ", set())])
def test_as_numbers(monkeypatch, value, want):
    monkeypatch.setenv("X_ASNS", value)
    assert NW._asns("X_ASNS") == want


@pytest.mark.parametrize("value", ["0", "4294967296", "abc", "-5", "64500x"])
def test_bad_as_numbers_refused(monkeypatch, value):
    monkeypatch.setenv("X_ASNS", value)
    with pytest.raises(SystemExit):
        NW._asns("X_ASNS")


@pytest.fixture
def owners(monkeypatch, tmp_path):
    for name in ("starts", "ends", "asn"):
        monkeypatch.setattr(NW.Owners, name, {4: [], 6: []})

    def load(text):
        p = tmp_path / "asn.tsv"
        p.write_text(text)
        NW.Owners.load(str(p))
    return load


def test_owner_database_rows(owners):
    owners("45.90.0.0\t45.90.0.255\t64502\tXX\tC\n"            # out of order: sorted on load
           "45.80.0.0\t45.80.255.255\t64500\tXX\tA\n"
           "45.81.0.0\t45.81.0.255\t64501\n"                    # just three columns: enough
           "45.82.0.0\t45.82.0.255\n"                           # two: skipped
           "45.83.0.0\t45.83.0.255\t0\tNone\tNot routed\n"      # nobody announces it
           "45.84.0.9\t45.84.0.1\t64503\tXX\tBackwards\n"       # last before first
           "45.85.0.0\t2a0d::1\t64504\tXX\tMixed\n"
           "bogus\t45.86.0.1\t64505\n"
           "2a0d::\t2a0d::ffff\t64506\tXX\tSix\n")
    of = NW.Owners.of
    assert of("45.80.0.0") == 64500 and of("45.80.255.255") == 64500 and of("45.79.255.255") is None
    assert of("45.81.0.7") == 64501 and of("45.90.0.1") == 64502
    assert of("45.82.0.1") is None and of("45.83.0.1") is None and of("45.84.0.5") is None
    assert of("45.85.0.1") is None and of("2a0d::5") == 64506 and of("2a0d::/64") == 64506
    assert of("::ffff:45.80.1.1") == 64500 and of("1.1.1.1") is None and of("junk") is None


def test_owner_database_problems(owners, tmp_path):
    with pytest.raises(SystemExit):
        NW.Owners.load(str(tmp_path / "missing.tsv"))
    with pytest.raises(SystemExit):
        owners("45.82.0.0\t45.82.0.255\n")


def test_owner_verdict_with_one_list(owners, monkeypatch):
    owners("45.80.0.0\t45.80.255.255\t64500\n45.81.0.0\t45.81.255.255\t64501\n")
    monkeypatch.setattr(NW, "BLOCK_ASNS", frozenset({64500}))
    monkeypatch.setattr(NW, "HOSTING_ASNS", frozenset())
    assert NW.owner_verdict("45.80.0.1") == "block" and NW.owner_verdict("45.81.0.1") is None
    monkeypatch.setattr(NW, "BLOCK_ASNS", frozenset())
    monkeypatch.setattr(NW, "HOSTING_ASNS", frozenset({64501}))
    assert NW.owner_verdict("45.81.0.1") == "hosting" and NW.owner_verdict("45.80.0.1") is None
    s = {"client": ("45.80.0.1", 1), "headers": []}
    assert FR._hosting_bits(s) == 0
    assert FR._hosting_bits(dict(s, client=("45.81.0.1", 1))) == NW.HOSTING_BITS


def test_check_page_only_when_guarding_another_app(monkeypatch):
    from test_security import login
    c = client()
    login(c)                                   # past the gate, so the route itself answers
    patch(monkeypatch, "EDGE", False)
    assert c.get("/security/page").status_code == 404
    patch(monkeypatch, "EDGE", True)
    r = c.get("/security/page")
    assert r.status_code == 401 and "nonce-" in r.headers["content-security-policy"]
    nonce = r.headers["content-security-policy"].split("nonce-")[1].split("'")[0]
    assert ('nonce="%s"' % nonce) in r.text


def test_challenge_gets_harder_step_by_step(monkeypatch):
    from test_security import _clock
    t = _clock(monkeypatch, (int(F.time.time()) // 60 + 2) * 60 + 0.0)    # a fresh minute: only this one counts
    soft = F.GLOBAL_MINT_SOFT
    key = "gm:%d" % int(t[0] // 60)
    try:
        for total, extra in ((soft, 0), (soft + 1, 1), (2 * soft, 2), (4 * soft, 3), (64 * soft, 3)):
            have = asyncio.run(F.store.incr(key, 120, 0))
            asyncio.run(F.store.incr(key, 120, total - have))
            assert client().get("/security/challenge").json()["difficulty"] == F.POW_BITS + extra, total
    finally:
        asyncio.run(F.store.delete(key))


def test_failed_verification_is_an_offence():
    import random
    ip = "10.74.%d.%d" % (random.randrange(250), random.randrange(1, 250))
    assert client(ip=ip).post("/security/verify", json={"challenge": "1.2.3.4", "nonce": "1"}).status_code == 403
    assert asyncio.run(F.store.incr("st:" + ip, 60, 0)) == 2
