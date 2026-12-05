"""DEX string pool and class_defs: multi-byte lengths, out-of-range indexes and offsets (skipped, not fatal),
damaged strings and headers."""

from __future__ import annotations

import struct

import pytest

from firmbom.analyze import dex

from test_java_classes import make_dex

CLASSES = ["Lcom/acme/a/A;", "Lcom/acme/b/B;"]


def _hdr(buf: bytes) -> dict[str, int]:
    n_str, o_str, n_typ, o_typ = struct.unpack_from("<4I", buf, 56)
    n_cls, o_cls = struct.unpack_from("<2I", buf, 96)
    return {"n_str": n_str, "o_str": o_str, "n_typ": n_typ, "o_typ": o_typ, "n_cls": n_cls, "o_cls": o_cls}


def test_multi_byte_uleb_length():
    long = "L" + "x" * 200 + ";"
    # make_dex writes one-byte lengths; a real DEX writes uleb128(202) = ca 01
    assert dex._string(b"pad" + b"\xca\x01" + long.encode() + b"\0", 3) == long


def test_uleb_too_long():
    with pytest.raises(ValueError):
        dex._uleb(b"\xff" * 6, 0)


@pytest.mark.parametrize("field, value", [("t", 99), ("s", 99), ("off", 1 << 30)])
def test_out_of_range_class_def_is_skipped(field, value):
    buf = bytearray(make_dex(CLASSES))
    h = _hdr(buf)
    strs = sorted(set(CLASSES) | {"Ljava/lang/Object;"})
    first = strs.index(CLASSES[0])
    if field == "t":
        struct.pack_into("<I", buf, h["o_cls"], value)  # type index past type_ids
    elif field == "s":
        struct.pack_into("<I", buf, h["o_typ"] + 4 * first, value)  # string index past string_ids
    else:
        struct.pack_into("<I", buf, h["o_str"] + 4 * first, value)  # string data offset past the file
    assert dex.defined_classes(bytes(buf)) == [CLASSES[1]]


@pytest.mark.parametrize("field", ["n_cls", "o_cls", "o_typ", "o_str"])
def test_tables_past_the_file_give_nothing(field):
    buf = bytearray(make_dex(CLASSES))
    at = {"n_cls": 96, "o_cls": 100, "o_typ": 68, "o_str": 60}[field]
    struct.pack_into("<I", buf, at, dex.MAX_CLASSES + 1 if field == "n_cls" else len(buf))
    assert dex.defined_classes(bytes(buf)) == []


def test_strings_pool_checks():
    buf = bytearray(make_dex(CLASSES, ["okhttp/4.9.0"]))
    assert "okhttp/4.9.0" in dex.strings(bytes(buf))
    assert dex.strings(b"not a dex" * 20) == []
    big = bytearray(buf)
    struct.pack_into("<I", big, 56, dex.MAX_STRINGS + 1)
    assert dex.strings(bytes(big)) == []
    past = bytearray(buf)
    struct.pack_into("<I", past, 60, len(buf))
    assert dex.strings(bytes(past)) == []
    # one string offset past the file: that string is skipped, the rest read
    h = _hdr(buf)
    skip = bytearray(buf)
    struct.pack_into("<I", skip, h["o_str"], 1 << 30)
    assert len(dex.strings(bytes(skip))) == h["n_str"] - 1


def test_unterminated_string_gives_nothing():
    buf = make_dex(CLASSES)
    cut = buf.rstrip(b"\0")[:-1]  # the last string loses its NUL (and a byte)
    assert dex.strings(cut) == []


def test_version_byte_must_end_in_nul():
    buf = bytearray(make_dex(CLASSES))
    buf[7] = 0x41
    assert dex.strings(bytes(buf)) == [] and dex.defined_classes(bytes(buf)) == []
