"""Fixtures shared by several test files."""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "attacks"))
from test_security import F  # noqa: E402
from echo_upstream import free_port  # noqa: E402,F401  (a port no outgoing connection can take before a server binds it)

import pytest  # noqa: E402

from fortress import apikeys  # noqa: E402

KEY = "fk_" + "g" * 43


@pytest.fixture
def clock(monkeypatch):
    """Frozen clock in the middle of a fresh rate window and minute (multiples of 60 are multiples of W)."""
    t = [(int(F.time.time()) // 600 + 1) * 600 + 5.0]
    monkeypatch.setattr(F.time, "time", lambda: t[0])
    return t


@pytest.fixture
def keyed(monkeypatch):
    name = "gate-%d" % random.randrange(10 ** 6)
    monkeypatch.setattr(apikeys, "KEYS", {apikeys.key_hash(KEY): name})
    monkeypatch.setattr(apikeys, "RATE_MAX", 3)
    return name
