# -*- coding: utf-8 -*-
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
from tqm_audit import audit_dmarc, audit_dsgvo_html, validate_public_domain


def test_blocks_ssrf_targets():
    for bad in ("127.0.0.1", "localhost", "169.254.169.254", "10.0.0.1", "192.168.1.1"):
        with pytest.raises(ValueError):
            validate_public_domain(bad)


def test_dsgvo_detects_google_fonts_and_missing_headers():
    res = audit_dsgvo_html("example.com", '<link href="https://fonts.googleapis.com/css">', {})
    assert res["score"] < 50
    assert any("Google Fonts" in f for f in res["findings"])


def test_dmarc_scoring():
    def fake_dns(name, rtype):
        if rtype == "MX":
            return ["10 mail.example.com."]
        if rtype == "TXT" and name == "example.com":
            return ['"v=spf1 mx -all"']
        if rtype == "TXT" and name == "_dmarc.example.com":
            return ['"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"']
        return []

    res = audit_dmarc("example.com", dns_fn=fake_dns)
    assert res["score"] == 100
    assert res["findings"] == []
