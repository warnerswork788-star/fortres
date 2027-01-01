"""The standalone SSRF guard library (fortress/ssrfguard.py): usable with no Fortress config. Always refuses
cloud-metadata / link-local (through IPv4-mapped / NAT64 / integer spellings); an explicit allowlist can narrow
but never override the always-blocked set."""
import ipaddress
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress import ssrfguard as s   # noqa: E402


def test_metadata_and_linklocal_always_blocked():
    for u in ("http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/", "http://metadata/",
              "http://metadata.google.internal./", "http://METADATA.GOOGLE.INTERNAL/", "http://169.254.169.254:80/",
              "http://[::ffff:169.254.169.254]/", "http://[::ffff:a9fe:a9fe]/", "http://2852039166/",
              "http://[64:ff9b::169.254.169.254]/", "http://[64:ff9b::a9fe:a9fe]/"):
        assert s.check(u)[0] is False, u


def test_public_and_private_allowed_without_allowlist():
    assert s.check("http://127.0.0.1:3000/")[0] is True            # literal localhost, no DNS
    assert s.check("http://10.1.2.3:8080/")[0] is True             # literal RFC1918
    assert s.check("http://backend.nonexistent.invalid:3000/")[0] is True   # unresolvable -> no block hit
    assert s.check("http://[64:ff9b::8.8.8.8]/")[0] is True        # NAT64 wrapping a public v4 is fine


def test_no_host_is_refused():
    assert s.check("not a url")[0] is False
    assert s.check("")[0] is False


def test_allowlist_narrows_but_cannot_override_block():
    assert s.check("http://api.acme.com/", allow=["api.acme.com"])[0] is True        # host match (no DNS needed)
    assert s.check("http://10.5.5.5:8080/", allow=["10.0.0.0/8"])[0] is True          # CIDR match on a literal
    assert s.check("http://evil.example.invalid/", allow=["api.acme.com"])[0] is False  # not listed
    assert s.check("http://169.254.169.254/", allow=["0.0.0.0/0"])[0] is False        # allowlist can't reach metadata


def test_blocked_ip_primitive():
    assert s.blocked_ip(ipaddress.ip_address("169.254.169.254")) is True
    assert s.blocked_ip(ipaddress.ip_address("::ffff:169.254.169.254")) is True
    assert s.blocked_ip(ipaddress.ip_address("8.8.8.8")) is False


def test_importable_without_fortress_config():
    # ssrfguard must not import fortress.config (that would need SERVER_SECRET etc.) -- the point of a library.
    import fortress.ssrfguard as mod
    assert "fortress.config" not in repr(getattr(mod, "__dict__", {}))
    assert not any(getattr(v, "__name__", "") == "fortress.config" for v in vars(mod).values())
