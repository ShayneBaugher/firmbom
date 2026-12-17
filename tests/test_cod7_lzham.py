"""LZHAM: streams written by the reference codec (lzham_codec_devel 1.1, see fixtures/cod7/README.md)."""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, OutputLimit, lzham
from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "cod7" / "lzham"
GPL_SHA = "9f87debd6493e1e8ed975e393ae292439d7416322ee688f9796948649ce68a60"  # two copies of the GPL-3 text, 70298 bytes
GPL_LEN = 70298
SHA = {
    "gpl": (GPL_SHA, GPL_LEN),
    "zero100k": (hashlib.sha256(bytes(100000)).hexdigest(), 100000),
    "one": (hashlib.sha256(b"a").hexdigest(), 1),
    "rnd70k": ("fe1db315f1c220c8c2a4569933aeb87069e7703881728969cf0bc1f261f8e175", 70000),
}
RATES = {"m2d18h4": 4, "m2d22h20": 20, "m1d20h1": 1}


def lzh0(name: str):
    d = (FIX / name).read_bytes()
    assert d[:4] == b"LZH0"
    return d, d[4], int.from_bytes(d[5:13], "little")


@pytest.mark.parametrize("path", sorted(FIX.glob("*.lzh")), ids=lambda p: p.name)
def test_container_files_match_the_reference(path):
    d, dict_log2, size = lzh0(path.name)
    key = path.name.split(".")[0]
    rate = RATES.get(path.name.split(".")[1], lzham.DEFAULT_RATE)
    out, used = lzham.decompress_ex(d[13:], dict_log2, size, rate)
    assert (hashlib.sha256(out).hexdigest(), len(out)) == SHA[key]
    assert used == len(d) - 13


@pytest.mark.parametrize("name,zlib_style", [("gpl.sync.lzraw", False), ("gpl.full.lzraw", False),
                                             ("gpl.sync.zlib.lzraw", True), ("gpl.none.zlib.lzraw", True)])
def test_flush_blocks_and_zlib_header(name, zlib_style):
    d = (FIX / name).read_bytes()
    out, used = lzham.decompress_zlib_ex(d, 1 << 20) if zlib_style else lzham.decompress_ex(d, 20, 1 << 20)
    assert hashlib.sha256(out).hexdigest() == GPL_SHA and used == len(d)


def test_sync_flush_streams_have_sync_blocks():
    d = (FIX / "gpl.sync.lzraw").read_bytes()
    assert b"\x00\x00\xff\xff" in d  # the 0x0000 0xFFFF marker the codec writes for a sync block
    assert (FIX / "gpl.full.lzraw").stat().st_size > (FIX / "gpl.none.zlib.lzraw").stat().st_size  # full flush resets models


def test_wrong_rate_fails_the_checksum():
    d, dict_log2, size = lzh0("gpl.m2d22h20.lzh")
    with pytest.raises(CodecError):
        lzham.decompress_ex(d[13:], dict_log2, size, lzham.DEFAULT_RATE)


def test_output_limit_and_truncation_and_flips():
    d, dict_log2, size = lzh0("gpl.m4d20.lzh")
    with pytest.raises(OutputLimit):
        lzham.decompress_ex(d[13:], dict_log2, size - 1)
    for cut in (1, 4, 5, len(d) - 14, 100):
        with pytest.raises(CodecError):
            lzham.decompress_ex(d[13:-cut], dict_log2, size)
    rnd = random.Random(7)
    body = d[13:]
    for _ in range(60):
        b = bytearray(body)
        b[rnd.randrange(len(b))] ^= 1 << rnd.randrange(8)
        try:
            out, _used = lzham.decompress_ex(bytes(b), dict_log2, size)
        except CodecError:
            continue
        assert hashlib.sha256(out).hexdigest() == GPL_SHA  # a flip that changes nothing (padding bits)


def test_random_blobs_are_refused():
    rnd = random.Random(3)
    for _ in range(40):
        blob = bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 300)))
        try:
            lzham.decompress_ex(blob, 20, 1 << 16)
        except CodecError:
            continue
        pytest.fail("random data decoded with a valid Adler-32")


def test_slot_tables_match_the_reference():
    assert lzham._BASE[:6] == [0, 1, 2, 3, 4, 6] and lzham._BASE[48:54] == [
        0x1000000, 0x1800000, 0x2000000, 0x3000000, 0x4000000, 0x6000000]
    assert lzham._BASE[127] == 0x9A000000 + 0 and lzham._EXTRA[127] == 25


def scan(tmp: Path, data: bytes, name: str):
    p = tmp / name
    p.write_bytes(data)
    return Extractor(tmp / "w").scan(p)


def file_hashes(tree):
    root = tree.nodes[0].path
    return {n.path[len(root) + 1:]: n.sha256 for n in tree.nodes if n.kind == "file" and n.path != root and n.sha256}


@pytest.mark.parametrize("name", sorted(p.name for p in FIX.glob("*.lzh")))
def test_handler_opens_container_files(tmp_path, name):
    tree = scan(tmp_path, (FIX / name).read_bytes(), name)
    assert tree.nodes[0].fmt == "lzham"
    sha, _n = SHA[name.split(".")[0]]
    assert list(file_hashes(tree).values()) == [sha]
    assert not tree.nodes[0].meta.get("warnings")


def test_handler_finds_the_rate_itself(tmp_path):
    tree = scan(tmp_path, (FIX / "gpl.m2d22h20.lzh").read_bytes(), "x.lzh")
    assert tree.nodes[0].meta["format_info"]["lzham"]["table_update_rate"] == 20
    assert list(file_hashes(tree).values()) == [GPL_SHA]


def test_handler_names_a_corrupt_stream(tmp_path):
    d = bytearray((FIX / "gpl.m4d20.lzh").read_bytes())
    d[-3] ^= 0x55
    tree = scan(tmp_path, bytes(d), "bad.lzh")
    assert tree.nodes[0].fmt == "lzham"
    assert not file_hashes(tree)
    assert tree.nodes[0].meta["format_info"]["lzham_unread"]["reason"]
    assert tree.nodes[0].meta.get("warnings")


def test_handler_refuses_a_header_without_a_stream(tmp_path):
    for name, blob in (("a.bin", b"LZH0" + bytes([40]) + bytes(40)), ("b.bin", b"LZH0" + bytes(60))):
        assert scan(tmp_path, blob, name).nodes[0].fmt != "lzham"
