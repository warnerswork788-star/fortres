"""mTLS to the backend: the shared TLS context builder, and a real mutual-TLS handshake proving Fortress
presents its client certificate and verifies the backend against a private CA."""
import asyncio
import os
import shutil
import ssl
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_security import F  # noqa: E402,F401

import pytest  # noqa: E402

from fortress import gateway as G  # noqa: E402

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not available")


def _make_certs(d):
    """A private CA, a server cert and a client cert signed by it (openssl, no interaction)."""
    def run(*a):
        subprocess.run(a, cwd=d, check=True, capture_output=True)
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt",
        "-subj", "/CN=Test CA", "-days", "1",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for who, cn in (("server", "localhost"), ("client", "fortress")):
        run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "%s.key" % who, "-out", "%s.csr" % who,
            "-subj", "/CN=%s" % cn)
        run("openssl", "x509", "-req", "-in", "%s.csr" % who, "-CA", "ca.crt", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "%s.crt" % who, "-days", "1")
    return d


def _patch(monkeypatch, **kw):
    for k, v in kw.items():
        monkeypatch.setattr(G, k, v)


def test_context_defaults_verify(monkeypatch):
    _patch(monkeypatch, UPSTREAM_CA="", UPSTREAM_CLIENT_CERT="", UPSTREAM_CLIENT_KEY="", UPSTREAM_TLS_VERIFY=True)
    ctx = G.upstream_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True


def test_context_verify_off(monkeypatch):
    _patch(monkeypatch, UPSTREAM_CA="", UPSTREAM_CLIENT_CERT="", UPSTREAM_CLIENT_KEY="", UPSTREAM_TLS_VERIFY=False)
    ctx = G.upstream_ssl_context()
    assert ctx.verify_mode == ssl.CERT_NONE and ctx.check_hostname is False


def test_real_mutual_tls_handshake(tmp_path, monkeypatch):
    d = _make_certs(str(tmp_path))
    j = lambda n: os.path.join(d, n)

    # Fortress's client side: present client.crt, trust the private CA.
    _patch(monkeypatch, UPSTREAM_CA=j("ca.crt"), UPSTREAM_CLIENT_CERT=j("client.crt"),
           UPSTREAM_CLIENT_KEY=j("client.key"), UPSTREAM_TLS_VERIFY=True)

    async def main():
        # Backend TLS server that REQUIRES a client certificate signed by the CA.
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(j("server.crt"), j("server.key"))
        srv_ctx.load_verify_locations(j("ca.crt"))
        srv_ctx.verify_mode = ssl.CERT_REQUIRED
        seen = {}

        async def handle(reader, writer):
            cert = writer.get_extra_info("ssl_object").getpeercert()
            seen["cn"] = dict(x[0] for x in cert["subject"])["commonName"]
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=srv_ctx)
        port = server.sockets[0].getsockname()[1]
        async with server:
            # Fortress side: open with the context under test; hostname "localhost" matches the server cert CN.
            r, w = await asyncio.open_connection("127.0.0.1", port, ssl=G.upstream_ssl_context(),
                                                 server_hostname="localhost")
            await asyncio.sleep(0.05)
            w.close()
        return seen.get("cn")

    assert asyncio.run(main()) == "fortress"     # the server authenticated Fortress's client cert


def test_handshake_fails_without_client_cert(tmp_path, monkeypatch):
    d = _make_certs(str(tmp_path))
    j = lambda n: os.path.join(d, n)
    # No client cert presented -> a client-cert-requiring server must reject the handshake.
    _patch(monkeypatch, UPSTREAM_CA=j("ca.crt"), UPSTREAM_CLIENT_CERT="", UPSTREAM_CLIENT_KEY="",
           UPSTREAM_TLS_VERIFY=True)

    async def main():
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(j("server.crt"), j("server.key"))
        srv_ctx.load_verify_locations(j("ca.crt"))
        srv_ctx.verify_mode = ssl.CERT_REQUIRED

        async def handle(reader, writer):
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=srv_ctx)
        port = server.sockets[0].getsockname()[1]
        async with server:
            try:
                r, w = await asyncio.open_connection("127.0.0.1", port, ssl=G.upstream_ssl_context(),
                                                     server_hostname="localhost")
                await asyncio.sleep(0.05)
                data = await r.read(1)      # force the handshake/read to surface the rejection
                w.close()
                return data == b""          # server dropped us
            except ssl.SSLError:
                return True
        return False

    assert asyncio.run(main())
