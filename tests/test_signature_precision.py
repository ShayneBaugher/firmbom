"""Signature precision: OpenSSL's two-letter releases, and documentation prose that names another release."""

from __future__ import annotations

from firmbom.analyze import signatures as S


def _hits(items):
    return {(h.sig, h.version) for h in S.get_database().scan(items)}


def test_openssl_two_letter_release_is_not_truncated():
    assert ("openssl", "1.0.2zk") in _hits([(0, "OpenSSL 1.0.2zk  30 Sep 2025")])
    assert ("openssl", "1.0.2z") in _hits([(0, "OpenSSL 1.0.2z  20 Jun 2019")])
    assert ("openssl", "1.1.1w") in _hits([(0, "OpenSSL 1.1.1w  11 Sep 2023")])
    assert ("openssl", "3.0.13") in _hits([(0, "OpenSSL 3.0.13 30 Jan 2024")])


def test_prose_naming_another_release_is_no_sighting():
    for text in ("needs OpenSSL 1.1.1 for TLS 1.3", "tested with OpenSSL 1.0.2k and others",
                 "compatible with OpenSSL 3.0.2", "recommended OpenSSL 3.0.8"):
        assert ("openssl", text.split("OpenSSL ")[1].split()[0]) not in _hits([(0, text)]), text
