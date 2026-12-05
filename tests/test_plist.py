"""The bounded property-list reader (analyze/plist.py): XML and binary documents, and hostile input.

Binary documents are built in code (``make_bplist``, ``raw_bplist``) from invented values; no sample files
are committed.
"""

from __future__ import annotations

import datetime as dt
import struct

import pytest

from firmbom.analyze import plist
from firmbom.analyze.plist import parse_plist

# --- builders ----------------------------------------------------------------------


def raw_bplist(objects: list[bytes], top: int = 0, ref_size: int = 1, offset_size: int = 1,
               num_objects: int | None = None, table_at: int | None = None) -> bytes:
    """A binary plist whose object bytes are ``objects`` in order (the offset table follows them)."""
    body = bytearray(b"bplist00")
    offsets = []
    for obj in objects:
        offsets.append(len(body))
        body += obj
    tat = len(body) if table_at is None else table_at
    for off in offsets:
        body += off.to_bytes(offset_size, "big")
    body += bytes(6) + bytes([offset_size, ref_size])
    body += (len(objects) if num_objects is None else num_objects).to_bytes(8, "big")
    body += top.to_bytes(8, "big") + tat.to_bytes(8, "big")
    return bytes(body)


def _header(kind: int, n: int) -> bytes:
    if n < 15:
        return bytes([(kind << 4) | n])
    return bytes([(kind << 4) | 15, 0x11]) + n.to_bytes(2, "big")  # 0x11: an int of 2**1 bytes


def make_bplist(value) -> bytes:
    """Encode str/int/float/bool/None/bytes/dt.datetime/list/dict as a binary plist (under 256 objects)."""
    objs: list[bytes] = []

    def add(v) -> int:
        idx = len(objs)
        objs.append(b"")
        if v is None:
            objs[idx] = b"\x00"
        elif v is False:
            objs[idx] = b"\x08"
        elif v is True:
            objs[idx] = b"\x09"
        elif isinstance(v, int):
            objs[idx] = b"\x13" + v.to_bytes(8, "big", signed=True)
        elif isinstance(v, float):
            objs[idx] = b"\x23" + struct.pack(">d", v)
        elif isinstance(v, dt.datetime):
            secs = (v - dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc)).total_seconds()
            objs[idx] = b"\x33" + struct.pack(">d", secs)
        elif isinstance(v, bytes):
            objs[idx] = _header(4, len(v)) + v
        elif isinstance(v, str):
            if v.isascii():
                objs[idx] = _header(5, len(v)) + v.encode("ascii")
            else:
                raw = v.encode("utf-16-be")
                objs[idx] = _header(6, len(v)) + raw
        elif isinstance(v, list):
            refs = [add(x) for x in v]
            objs[idx] = _header(0xA, len(v)) + bytes(refs)
        elif isinstance(v, dict):
            keys = [add(k) for k in v]
            vals = [add(x) for x in v.values()]
            objs[idx] = _header(0xD, len(v)) + bytes(keys + vals)
        else:
            raise TypeError(type(v))
        return idx

    top = add(value)
    return raw_bplist(objs, top=top)


def xml(body: str) -> bytes:
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            f'<plist version="1.0">{body}</plist>').encode()


# --- XML ---------------------------------------------------------------------------


def test_xml_document_with_every_element_kind():
    doc = xml("<dict>"
              "<key>name</key><string>Acme</string>"
              "<key>count</key><integer>42</integer>"
              "<key>hex</key><integer>0x10</integer>"
              "<key>ratio</key><real>1.5</real>"
              "<key>on</key><true/><key>off</key><false/>"
              "<key>blob</key><data>AQID</data>"
              "<key>when</key><date>2001-01-01T00:00:10Z</date>"
              "<key>list</key><array><string>a</string><integer>1</integer></array>"
              "</dict>")
    assert parse_plist(doc) == {"name": "Acme", "count": 42, "hex": 16, "ratio": 1.5, "on": True,
                                "off": False, "blob": b"\x01\x02\x03", "when": 10.0,
                                "list": ["a", 1]}


def test_xml_without_doctype_and_with_bom_and_whitespace():
    body = b"\xef\xbb\xbf \n<plist><dict><key>k</key><string>v</string></dict></plist>"
    assert parse_plist(body) == {"k": "v"}


def test_xml_root_element_directly_is_accepted():
    assert parse_plist(b"<dict><key>k</key><integer>1</integer></dict>") == {"k": 1}


def test_xml_key_with_no_text_is_empty_string():
    assert parse_plist(b"<plist><dict><key/><string>x</string></dict></plist>") == {"": "x"}


@pytest.mark.parametrize("body", [
    "<!DOCTYPE x [<!ENTITY a 'b'>]><plist><string>x</string></plist>",
    "<plist><!ENTITY a 'b'><string>x</string></plist>",
])
def test_xml_entities_are_refused(body):
    with pytest.raises(ValueError, match="entities|DOCTYPE|declares"):
        parse_plist(body.encode())


@pytest.mark.parametrize("body,match", [
    ("<plist><integer>zz</integer></plist>", "bad integer"),
    ("<plist><real>x</real></plist>", "bad real"),
    ("<plist><data>!!!</data></plist>", "bad data"),
    ("<plist><date>yesterday</date></plist>", "bad date"),
    ("<plist><sparkle/></plist>", "unknown property list element"),
    ("<plist><dict><key>a</key></dict></plist>", "unpaired key"),
    ("<plist><dict><string>a</string><string>b</string></dict></plist>", "not a key element"),
    ("<plist><string>a</string><string>b</string></plist>", "exactly one value"),
])
def test_xml_bad_values_are_refused(body, match):
    with pytest.raises(ValueError, match=match):
        parse_plist(body.encode())


def test_xml_parse_error_is_a_value_error():
    with pytest.raises(ValueError, match="bad XML"):
        parse_plist(b"<plist><string>unclosed</plist>")


def test_xml_nesting_limit():
    deep = "<array>" * (plist.MAX_DEPTH + 5) + "</array>" * (plist.MAX_DEPTH + 5)
    with pytest.raises(ValueError, match="nested too deeply"):
        parse_plist(f"<plist>{deep}</plist>".encode())


def test_document_size_limit():
    with pytest.raises(ValueError, match="too large"):
        parse_plist(b"<" + b"a" * (plist.MAX_DOCUMENT + 1))


@pytest.mark.parametrize("data", [b"", b"   ", b"plain text", b"\x00\x01\x02", b"<"])
def test_not_a_plist(data):
    with pytest.raises(ValueError):
        parse_plist(data)


# --- binary ------------------------------------------------------------------------


def test_binary_round_trip_of_every_kind():
    value = {"ascii": "Acme", "unicode": "Zeta é", "int": 7, "neg": -3, "big": 2 ** 40,
             "real": 2.5, "yes": True, "no": False, "nothing": None, "blob": b"\x00\xff",
             "when": dt.datetime(2001, 1, 1, 0, 0, 12, tzinfo=dt.timezone.utc),
             "list": [1, "two", [3]], "long": "x" * 300}
    got = parse_plist(make_bplist(value))
    assert got == {**value, "nothing": None, "when": 12.0}


def test_binary_float_uid_and_signed_wide_int():
    assert parse_plist(raw_bplist([b"\x22" + struct.pack(">f", 0.25)])) == 0.25   # single precision
    assert parse_plist(raw_bplist([b"\x80\x05"])) == 5                             # UID, one byte
    assert parse_plist(raw_bplist([b"\x13" + (2 ** 63).to_bytes(8, "big")])) == -(2 ** 63)


def test_binary_long_length_header_and_utf16_data():
    assert parse_plist(raw_bplist([_header(0x5, 300) + b"a" * 300])) == "a" * 300
    assert parse_plist(raw_bplist([_header(0x6, 2) + "Zz".encode("utf-16-be")])) == "Zz"


def test_binary_singletons_and_empty_containers():
    assert parse_plist(raw_bplist([b"\x0f"])) is None
    assert parse_plist(raw_bplist([b"\xa0"])) == []
    assert parse_plist(raw_bplist([b"\xd0"])) == {}


def test_binary_bad_layout_is_refused():
    good = make_bplist({"k": 1})
    cases = {
        "truncated": good[:20],
        "zero objects": raw_bplist([b"\x09"], num_objects=0),
        "top out of range": raw_bplist([b"\x09"], top=3),
        "too many objects": raw_bplist([b"\x09"], num_objects=plist.MAX_OBJECTS + 1),
        "table past the end": raw_bplist([b"\x09"], table_at=10_000),
        "table before the header": raw_bplist([b"\x09"], table_at=4),
        "bad offset size": good[:-26] + bytes([9]) + good[-25:],
        "bad ref size": good[:-25] + bytes([0]) + good[-24:],
        "unknown marker": raw_bplist([b"\x70"]),
        "unknown singleton": raw_bplist([b"\x01"]),
        "unsupported integer width": raw_bplist([b"\x14" + bytes(16)]),
        "unsupported real width": raw_bplist([b"\x21" + bytes(2)]),
        "unsupported date": raw_bplist([b"\x32" + bytes(8)]),
        "unsupported real": raw_bplist([b"\x24" + bytes(16)]),
        "reference out of range": raw_bplist([b"\xa1\x09"]),
        "string past the end": raw_bplist([_header(0x5, 9) + b"ab"]),
        "length not an int": raw_bplist([b"\x5f\x20" + b"\x00"]),
        "length too large": raw_bplist([b"\x5f\x13" + (plist.MAX_LENGTH + 1).to_bytes(8, "big")]),
        "bad length width": raw_bplist([b"\x5f\x40\x00\x00\x00\x00"]),
    }
    for name, data in cases.items():
        with pytest.raises(ValueError):
            parse_plist(data)


def test_binary_offset_outside_objects_is_refused():
    doc = bytearray(raw_bplist([b"\x09"]))   # 8 header bytes, one object, a one-byte offset table, the trailer
    doc[len(doc) - 33] = 0x80                # the table's only offset: past the table itself
    with pytest.raises(ValueError, match="offset out of range"):
        parse_plist(bytes(doc))


def test_binary_self_reference_stops_at_depth():
    # object 0 is an array holding itself
    cyc = raw_bplist([_header(0xA, 1) + b"\x00"], top=0)
    with pytest.raises(ValueError):
        parse_plist(cyc)


def test_binary_shared_objects_count_against_the_budget(monkeypatch):
    monkeypatch.setattr(plist, "MAX_OBJECTS", 6)
    # an array of four references to one value: five visits, within the budget of six
    shared = raw_bplist([_header(0xA, 4) + b"\x01\x01\x01\x01", b"\x09"], top=0)
    assert parse_plist(shared) == [True, True, True, True]
    # nine references: ten visits
    many = raw_bplist([_header(0xA, 9) + bytes([1] * 9), b"\x09"], top=0)
    with pytest.raises(ValueError, match="too many objects"):
        parse_plist(many)


def test_binary_dict_keys_must_be_strings():
    # a dict whose key is an integer: the entry is dropped, the rest of the document is kept
    doc = raw_bplist([b"\xd1\x01\x02", b"\x13" + (5).to_bytes(8, "big"), b"\x09"], top=0)
    assert parse_plist(doc) == {}


def test_damaged_encoding_declaration_is_a_value_error():
    # found by the mutation test: ElementTree raised LookupError for an unknown encoding name
    with pytest.raises(ValueError, match="bad XML"):
        parse_plist(b'<?xml version="1.0" encoding="WTF-8"?><plist><string>x</string></plist>')
