"""DLP scanner (fortress/dlp.py): classify + mask sensitive data. Pure, so each detector is tested on a positive
and a negative (notably: Luhn validation, so a random digit run is not a 'credit card'); previews never leak."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fortress import dlp   # noqa: E402

CARD_OK = "4111111111111111"       # passes Luhn (Visa test number)
CARD_BAD = "4111111111111112"      # fails Luhn
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


def _types(text):
    return {f["type"] for f in dlp.findings(text)}


def test_credit_card_uses_luhn():
    assert "credit_card" in _types("card on file: 4111 1111 1111 1111 thanks")
    assert "credit_card" not in _types("order id 4111111111111112 (not a card)")   # fails Luhn
    assert "credit_card" not in _types("call 1-800-555-0100 ext 12345678")         # not card-shaped


def test_each_detector_fires():
    assert "ssn" in _types("SSN 123-45-6789")
    assert "aws_key" in _types("AKIAIOSFODNN7EXAMPLE here")
    assert "jwt" in _types("token " + JWT)
    assert "private_key" in _types("-----BEGIN RSA PRIVATE KEY-----\nMIIB...")
    assert "bearer_token" in _types("Authorization: Bearer abcdef0123456789xyz")
    assert "email" in _types("reach me at person@example.com")


def test_clean_text_has_no_findings():
    assert dlp.findings("The quarterly report is attached; revenue grew 12%.") == []


def test_redact_masks_everything_detected():
    text = "ssn 123-45-6789, card 4111111111111111, mail a@b.com, key AKIAIOSFODNN7EXAMPLE"
    red = dlp.redact(text)
    assert "123-45-6789" not in red and "4111111111111111" not in red
    assert "a@b.com" not in red and "AKIAIOSFODNN7EXAMPLE" not in red
    assert "[REDACTED:ssn]" in red and "[REDACTED:credit_card]" in red and "[REDACTED:email]" in red


def test_preview_does_not_leak_full_secret():
    f = dlp.findings("AKIAIOSFODNN7EXAMPLE")[0]
    assert f["type"] == "aws_key" and "IOSFODNN7EXAMPLE" not in f["sample"] and f["sample"].endswith("\u2026")


def test_scan_json_recurses_and_merges():
    obj = {"user": {"email": "a@b.com"}, "cards": ["4111111111111111", "x"], "note": "a@b.com"}
    found = {f["type"]: f for f in dlp.scan_json(obj)}
    assert found["email"]["count"] == 2 and found["credit_card"]["count"] == 1
