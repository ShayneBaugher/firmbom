"""The secret scanner's token rules are tried only in files that hold a literal every match contains. Inputs are
invented token-shaped strings built here."""

from __future__ import annotations

import re

from firmbom.audit import secrets as sec

A = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0"  # 40 characters of the token alphabet

SAMPLES = {
    "github-token": "ghp_" + A[:36],
    "github-fine-grained": "github_pat_" + (A * 3)[:82],
    "gitlab-pat": "glpat-" + A[:20],
    "slack-token": "xoxb-123456-654321-" + A[:20],
    "slack-webhook": "https://hooks.slack.com/services/T0ABCDEFGH/B0ABCDEFGH/" + A[:24],
    "stripe-secret": "sk_live_" + A[:30],
    "google-api-key": "AIza" + A[:35],
    "npm-token": "npm_" + A[:36],
    "pypi-token": "pypi-AgEIcHlwaS5vcmc" + (A * 2)[:60],
    "sendgrid-key": "SG." + A[:22] + "." + (A * 2)[:43],
    "twilio-api-key": "SK" + "0123456789abcdef" * 2,
    "digitalocean-token": "dop_v1_" + "0123456789abcdef" * 4,
    "shopify-token": "shpat_" + "0123456789abcdef" * 2,
    "azure-storage-key": "AccountKey=" + (A * 3)[:86] + "==",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dGVzdHNpZ25hdHVyZQ",
}


def test_every_token_rule_has_needles_that_its_matches_contain():
    assert set(sec.TOKEN_NEEDLES) == {r["id"] for r in sec.TOKEN_RULES}
    for rule, (rx, _kind, _desc) in zip(sec.TOKEN_RULES, sec.TOKEN_FORMATS):
        sample = SAMPLES[rule["id"]]
        assert rx.search(sample), rule["id"]
        assert any(n in sample for n in sec.TOKEN_NEEDLES[rule["id"]]), rule["id"]


def test_findings_are_the_same_with_and_without_the_prefilter(monkeypatch):
    text = "\n".join(f"x {t} y" for t in SAMPLES.values()) + "\nAKIAABCDEFGHIJKLMNOP\n"
    with_filter = sec.scan_content(text.encode(), "cfg.txt")
    assert {f["description"] for f in with_filter}  # the samples are found at all
    monkeypatch.setattr(sec, "TOKEN_NEEDLES", {})
    assert sec.scan_content(text.encode(), "cfg.txt") == with_filter


def test_a_binary_without_the_literals_costs_no_token_search(monkeypatch):
    calls = []

    class Counting:
        def __init__(self, rx):
            self.rx = rx

        def finditer(self, text):
            calls.append(1)
            return self.rx.finditer(text)

    monkeypatch.setattr(sec, "TOKEN_FORMATS", [(Counting(rx), k, d) for rx, k, d in sec.TOKEN_FORMATS])
    sec.scan_content(b"\x7fELF" + bytes(range(1, 200)) * 50, "libfoo.so")
    assert calls == []
    sec.scan_content(b"\x00 " + SAMPLES["npm-token"].encode(), "blob")
    assert len(calls) == 1  # only the npm rule's literal is present
    assert re.fullmatch(r"npm_[A-Za-z0-9]{36}", SAMPLES["npm-token"])
