"""Apple's DER entitlements (analyze/der.py) and the Mach-O code signature slot that carries them. Encoders
are written here from the layout the apple-codesign crate uses (wrapper 0x70, dictionary 0xB0, entries 0x30 of
a UTF8String key and a value, booleans 0x00/0xFF). Invented entitlement names."""

from __future__ import annotations

import struct

import pytest

from firmbom.analyze import der
from test_macho_entitlements import _ents_xml, _facts, _macho


def tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + n.to_bytes(size, "big") + body


def entry(key: str, value: bytes) -> bytes:
    return tlv(0x30, tlv(0x0C, key.encode()) + value)


def dict_of(*entries: bytes) -> bytes:
    return tlv(0xB0, b"".join(entries))


def wrapped(dict_body: bytes, version: bytes = b"\x01") -> bytes:
    return tlv(0x70, tlv(0x02, version) + dict_body)


def der_blob(dict_body: bytes | None = None, body: bytes | None = None) -> bytes:
    payload = body if body is not None else wrapped(dict_body)
    return struct.pack(">II", 0xFADE7172, 8 + len(payload)) + payload


SAMPLE = dict_of(
    entry("application-identifier", tlv(0x0C, b"ABCD1234.com.acme.app")),
    entry("get-task-allow", tlv(0x01, b"\xff")),
    entry("com.apple.security.app-sandbox", tlv(0x01, b"\x00")),
    entry("answer", tlv(0x02, b"\x2a")),
    entry("groups", tlv(0x30, tlv(0x0C, b"one") + tlv(0x0C, b"two"))),
    entry("nested", dict_of(entry("inner", tlv(0x0C, b"x")))),
)


def test_every_value_kind_is_read():
    got = der.parse_entitlements_der(wrapped(SAMPLE))
    assert got == {
        "application-identifier": "ABCD1234.com.acme.app", "get-task-allow": True,
        "com.apple.security.app-sandbox": False, "answer": 42, "groups": ["one", "two"],
        "nested": {"inner": "x"},
    }


def test_long_form_lengths_and_long_strings():
    big = "x" * 300
    got = der.parse_entitlements_der(wrapped(dict_of(entry("long", tlv(0x0C, big.encode())))))
    assert got == {"long": big}


def test_negative_and_eight_byte_integers():
    got = der.parse_entitlements_der(wrapped(dict_of(entry("neg", tlv(0x02, b"\xff")),
                                                     entry("wide", tlv(0x02, b"\x7f" + b"\xff" * 7)))))
    assert got == {"neg": -1, "wide": 2 ** 63 - 1}


@pytest.mark.parametrize("data,match", [
    (tlv(0x30, tlv(0x02, b"\x01") + dict_of()), "not wrapped"),                 # wrong outer tag
    (wrapped(dict_of(), version=b"\x02"), "version"),                             # version other than 1
    (tlv(0x70, tlv(0x02, b"\x01") + tlv(0x30, b"")), "other than the dictionary"),
    (tlv(0x70, tlv(0x02, b"\x01")), "no dictionary"),
    (wrapped(dict_of()) + b"\x00", "not wrapped"),                                # trailing bytes
    (wrapped(dict_of(entry("b", tlv(0x01, b"\x05")))), "neither"),                # boolean not 0x00/0xFF
    (wrapped(dict_of(entry("r", tlv(0x09, b"\x00")))), "not an entitlements value"),  # real
    (wrapped(dict_of(entry("i", tlv(0x02, bytes(9))))), "integer size"),           # integer too wide
    (wrapped(dict_of(tlv(0x0C, b"stray"))), "not a SEQUENCE"),                    # entry not a SEQUENCE
    (wrapped(dict_of(tlv(0x30, tlv(0x02, b"\x01") + tlv(0x01, b"\xff")))), "key and a value"),  # non-text key
    (wrapped(dict_of(entry("k", tlv(0x0C, b"v")))[:-1]), "past its parent"),       # truncated entry
    (b"\x70\x85\x00\x00\x00\x00\x05", "length form"),                             # five length bytes
    (b"\xbf\x1f", "high tag"),                                                    # high tag number
])
def test_malformed_entitlements_are_refused(data, match):
    with pytest.raises(ValueError, match=match):
        der.parse_entitlements_der(data)


def test_nesting_is_capped():
    deep = tlv(0x0C, b"leaf")
    for _ in range(der.MAX_DEPTH + 4):
        deep = tlv(0x30, deep)
    with pytest.raises(ValueError, match="nested too deeply"):
        der.parse_entitlements_der(wrapped(dict_of(entry("deep", deep))))


def test_element_count_is_capped(monkeypatch):
    monkeypatch.setattr(der, "MAX_ELEMENTS", 5)
    with pytest.raises(ValueError, match="too many elements"):
        der.parse_entitlements_der(wrapped(SAMPLE))


def test_der_slot_carries_the_entitlements_into_the_facts(tmp_path):
    sig = struct.pack(">III", 0xFADE0CC0, 12 + 8 + len(der_blob(SAMPLE)), 1) + struct.pack(">II", 7, 20) \
        + der_blob(SAMPLE)
    facts = _facts(tmp_path, _macho(sig))
    assert facts["entitlements"]["get-task-allow"] is True
    assert facts["entitlements"]["groups"] == ["one", "two"]
    assert "nested" not in facts["entitlements"]   # dictionaries are dropped from the facts


def test_xml_slot_is_preferred_when_both_are_present(tmp_path):
    xml = _ents_xml({"source": "xml"})
    blob_xml = struct.pack(">II", 0xFADE7171, 8 + len(xml)) + xml
    blob_der = der_blob(dict_of(entry("source", tlv(0x0C, b"der"))))
    base = 12 + 16
    sig = struct.pack(">III", 0xFADE0CC0, base + len(blob_xml) + len(blob_der), 2) \
        + struct.pack(">II", 5, base) + struct.pack(">II", 7, base + len(blob_xml)) + blob_xml + blob_der
    facts = _facts(tmp_path, _macho(sig))
    assert facts["entitlements"] == {"source": "xml"}


def test_der_slot_with_the_xml_magic_adds_nothing(tmp_path):
    body = wrapped(dict_of())
    blob = struct.pack(">II", 0xFADE7171, 8 + len(body)) + body   # DER body under the XML magic
    sig = struct.pack(">III", 0xFADE0CC0, 12 + 8 + len(blob), 1) + struct.pack(">II", 7, 20) + blob
    assert "entitlements" not in _facts(tmp_path, _macho(sig))
