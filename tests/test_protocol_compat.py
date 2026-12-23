"""Fail loudly when the slowloris guard is silently disabled.

GuardedH11Protocol subclasses uvicorn's H11Protocol and overrides several of its methods, relying on internal
attributes (cycle, connections, limit_concurrency, ...). A uvicorn/h11 bump that renames or drops one of those
makes fortress/protocol.py fall back to _H11Protocol = None -- slowloris protection OFF -- which the connection
tests merely SKIP. This test is deliberately NOT under that skip: if uvicorn is installed but the guard is not
active for the pinned version, CI fails here instead of shipping with protection quietly off."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_security  # noqa: E402,F401  (sets the env and imports the app)

import pytest  # noqa: E402

from fortress import protocol as P  # noqa: E402


def _uvicorn():
    try:
        import uvicorn
        return uvicorn
    except ImportError:
        return None


@pytest.mark.skipif(_uvicorn() is None, reason="uvicorn not installed")
def test_slowloris_guard_active_for_pinned_uvicorn():
    uvicorn = _uvicorn()
    from uvicorn.protocols.http.h11_impl import H11Protocol
    assert P._H11Protocol is not None, (
        "GuardedH11Protocol is DISABLED for uvicorn %s: its internals changed, so slowloris protection is OFF. "
        "Re-check the hooks in fortress/protocol.py against this version, then update the pin in requirements.txt."
        % uvicorn.__version__)
    assert issubclass(P.GuardedH11Protocol, H11Protocol)
    for hook in P._GUARD_HOOKS:
        assert callable(getattr(H11Protocol, hook, None)), \
            "uvicorn %s no longer exposes %r (the guard overrides it)" % (uvicorn.__version__, hook)
