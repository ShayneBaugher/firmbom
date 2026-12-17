"""Zip method 98, PPMd var. I (``codecs/ppmd8.py``). Archives written by 7-Zip 23.01 (tests/fixtures/cod5/README.md); the
plain-text members are checked by SHA-256 and by the CRC-32 the zip stores."""

from __future__ import annotations

import hashlib
import random
import struct
import zipfile
import zlib
from functools import lru_cache
from pathlib import Path

import pytest
from test_cod_support import root_warnings, scan_bytes, shas

from firmbom.extract.codecs import ppmd8
from firmbom.extract.handlers import cod_zipmethods as M

FIX = Path(__file__).parent / "fixtures" / "cod5" / "ppmd8"
SHA = {
    "small10.bin": "c224fdef8fd829183004516dcf437404a61081cd0df50249ad8fdbb9379a53ea",
    "words60k.txt": "6651f9e248c079cdef0f18349c7e200209aa34487920d878d57a53b2400ff260",
    "mixed90.txt": "93df4f558ded2dc7289998f2be4b7f49ace5f55ea23b35de6fd0408446baaeaf",
}
ARCHIVES = ["basic.zip", "o2.zip", "o16.zip", "restart.zip", "cutoff.zip"]


@lru_cache(maxsize=None)
def decoded(name: str):
    """({member: sha256}, call counts of restart_model and cut_off) of one fixture; decoded once per test run."""
    seen = {"restart": 0, "cut": 0}
    saved = {}
    for attr, key in (("restart_model", "restart"), ("cut_off", "cut")):
        saved[attr] = orig = getattr(ppmd8.Ppmd8, attr)

        def wrap(self, *a, _o=orig, _k=key):
            seen[_k] += 1
            return _o(self, *a)

        setattr(ppmd8.Ppmd8, attr, wrap)
    try:
        with zipfile.ZipFile(FIX / name) as z:
            got = {zi.filename: hashlib.sha256(M.member(z.fp, zi, 1 << 24)).hexdigest() for zi in z.infolist()}
    finally:
        for attr, orig in saved.items():
            setattr(ppmd8.Ppmd8, attr, orig)
    return got, dict(seen)


@pytest.mark.parametrize("name", ARCHIVES)
def test_members_equal_the_inputs(name):
    got, _ = decoded(name)
    assert got and all(SHA[k] == v for k, v in got.items())


def test_restart_and_cut_off_restore_methods_both_ran():
    _, a = decoded("restart.zip")  # restore method 0: the 90 KB input overflows the 1 MiB model repeatedly
    assert a["restart"] >= 3 and a["cut"] == 0
    _, b = decoded("cutoff.zip")  # restore method 1: one restart (the first), then cut-offs
    assert b["restart"] == 1 and b["cut"] > 1000


@pytest.mark.parametrize("name,restore", [("basic.zip", 0), ("restart.zip", 0), ("cutoff.zip", 1), ("o16.zip", 1)])
def test_header_word_carries_the_restore_method(name, restore):
    raw = (FIX / name).read_bytes()
    nlen, xlen = struct.unpack_from("<HH", raw, 26)
    w = raw[30 + nlen + xlen] | raw[31 + nlen + xlen] << 8
    assert w >> 12 == restore and zipfile.ZipFile(FIX / name).infolist()[0].compress_type == 98


def test_engine_opens_the_archive(tmp_path):
    tree = scan_bytes(tmp_path, "basic.zip", (FIX / "basic.zip").read_bytes())
    assert set(SHA.values()) - {SHA["mixed90.txt"]} <= shas(tree)
    assert not [w for w in root_warnings(tree) if "PPMd" in w or "not decoded" in w]


def _member():
    with zipfile.ZipFile(FIX / "basic.zip") as z:
        zi = z.infolist()[0]  # small10.bin: 72 bytes, fast to decode many times
        return zi, M.raw_bytes(z.fp, zi)


def test_a_cut_stream_is_refused_or_fails_the_crc():
    zi, raw = _member()
    for keep in (2, 5, len(raw) // 2, len(raw) - 5):
        try:
            data = ppmd8.decode_zip(raw[:keep], zi.file_size)
        except ppmd8.PpmdError:
            continue
        assert zlib.crc32(data) != zi.CRC or keep >= len(raw) - 5


def test_corrupt_bytes_raise_only_ppmd_errors():
    zi, raw = _member()
    rnd = random.Random(5)
    for _ in range(40):
        b = bytearray(raw)
        for _ in range(3):
            b[rnd.randrange(2, len(b))] ^= 1 << rnd.randrange(8)
        try:
            out = ppmd8.decode_zip(bytes(b), zi.file_size)
        except ppmd8.PpmdError:
            continue
        assert len(out) == zi.file_size


def test_unsupported_and_oversized_parameters_are_named():
    zi, raw = _member()
    low = (raw[0] | raw[1] << 8) & 0xFFF
    for word, exc in (((2 << 12) | low, ppmd8.PpmdUnsupported),  # restore method 2: freeze
                      (0xFF5, ppmd8.PpmdTooBig),  # 256 MiB model
                      (0x0000, ppmd8.PpmdError)):  # order 1
        with pytest.raises(exc):
            ppmd8.decode_zip(struct.pack("<H", word) + raw[2:], 100)
    with pytest.raises(ppmd8.PpmdError):
        ppmd8.decode_zip(b"\x05\x00\x00", 10)


def test_random_data_with_a_valid_header_is_refused_or_bounded():
    zi, raw = _member()
    rnd = random.Random(2)
    for _ in range(5):
        blob = raw[:2] + bytes(rnd.randrange(256) for _ in range(3000))
        try:
            out = ppmd8.decode_zip(blob, 2000)
        except ppmd8.PpmdError:
            continue
        assert len(out) == 2000


def test_member_over_the_size_limit_is_named():
    _, raw = _member()
    with pytest.raises(M.MemberError, match="limit"):
        M.decode(98, raw, M.MAX_PPMD_OUT + 1, 1 << 30)


def test_output_is_bounded_by_the_requested_size():
    _, raw = _member()
    assert ppmd8.decode_zip(raw, 10) == b"hello hell"
