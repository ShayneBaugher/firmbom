"""LZH/LHA, ARJ and dump(8) volumes."""

from __future__ import annotations

import struct
from pathlib import Path
from zlib import crc32

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.handlers import legacy_archives as la

FIX = Path(__file__).parent / "fixtures" / "lzh"


def run(handler, path: Path, limits: Limits | None = None):
    ctx = ExtractContext(BlobStore(path.parent / ("_b_" + path.name)), limits or Limits(), path.parent)
    with open(path, "rb") as f:
        f.seek(0, 2)
        m = handler.probe(f, 0, f.tell())
    assert m is not None, "not recognised"
    handler.extract(path, 0, m.length, ctx, m)
    return ctx


def content(ctx, rel):
    return ctx.store.path(ctx.entries[rel].sha256).read_bytes()


def fixture(tmp_path: Path, name: str) -> Path:
    p = tmp_path / name
    p.write_bytes((FIX / name).read_bytes())
    return p


@pytest.mark.parametrize("name", ["test_read_format_lha_lh0.lzh", "test_read_format_lha_lh6.lzh",
                                  "test_read_format_lha_lh7.lzh", "test_read_format_lha_header0.lzh",
                                  "test_read_format_lha_header1.lzh", "test_read_format_lha_header2.lzh",
                                  "test_read_format_lha_header3.lzh"])
def test_lha_levels_and_methods(tmp_path, name):
    ctx = run(la.Lzh(), fixture(tmp_path, name))
    assert ctx.entries["file1"].size == 60 and ctx.entries["file2"].size == 78
    assert ctx.entries["dir"].kind == "dir"
    assert not ctx.warnings, ctx.warnings
    if "header3" not in name:
        assert ctx.entries["dir2/symlink1"].kind == "symlink" and ctx.entries["dir2/symlink1"].target == "../file1"


def test_lha_same_content_across_methods(tmp_path):
    a = run(la.Lzh(), fixture(tmp_path, "test_read_format_lha_lh0.lzh"))
    b = run(la.Lzh(), fixture(tmp_path, "test_read_format_lha_lh6.lzh"))
    c = run(la.Lzh(), fixture(tmp_path, "test_read_format_lha_lh7.lzh"))
    assert content(a, "file1") == content(b, "file1") == content(c, "file1")


def test_lha_lh5_and_sjis_names(tmp_path):
    ctx = run(la.Lzh(), fixture(tmp_path, "test_read_format_lha_bugfix_0.lzh"))
    assert ctx.entries["f"].size == 776 and not ctx.warnings
    ctx = run(la.Lzh(), fixture(tmp_path, "test_read_format_lha_filename_cp932.lzh"))
    assert "\u6f22\u5b57.txt" in ctx.entries


def test_lha_damaged_data_reported_not_stored(tmp_path):
    d = bytearray((FIX / "test_read_format_lha_lh6.lzh").read_bytes())
    for i in range(len(d) // 2, len(d) - 4):
        d[i] ^= 0x5A
    p = tmp_path / "bad.lzh"
    p.write_bytes(bytes(d))
    ctx = run(la.Lzh(), p)
    assert ctx.warnings


def test_lha_truncated_does_not_crash(tmp_path):
    d = (FIX / "test_read_format_lha_lh7.lzh").read_bytes()
    for cut in (10, 40, 100, 200, len(d) - 5):
        p = tmp_path / f"cut{cut}.lzh"
        p.write_bytes(d[:cut])
        try:
            run(la.Lzh(), p)
        except AssertionError:
            pass


def test_lh_decoder_garbage():
    import random
    rnd = random.Random(3)
    for _ in range(60):
        blob = bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 200)))
        try:
            la.lh_decode(blob, 1000, 14, 4)
        except la.RarError:
            pass


# ---- ARJ -------------------------------------------------------------------------------------------------
def arj_header(body: bytes, name: bytes = b"") -> bytes:
    basic = body + name + b"\0" + b"\0"  # file name and empty comment
    return b"\x60\xea" + struct.pack("<H", len(basic)) + basic + struct.pack("<I", crc32(basic)) + b"\0\0"


def arj_main() -> bytes:
    body = bytes([30, 11, 1, 0, 0, 0, 2, 0]) + struct.pack("<IIIIHHH", 0x5A210000, 0, 0, 0, 0, 0, 0)
    return arj_header(body, b"a.arj")


def arj_file(name: bytes, data: bytes, method: int, packed: bytes | None = None, crc: int | None = None) -> bytes:
    packed = data if packed is None else packed
    body = bytes([30, 11, 1, 0, 0, method, 0, 0]) + struct.pack(
        "<IIIIHHH", 0x5A210000, len(packed), len(data), crc32(data) if crc is None else crc, 0, 0, 0)
    return arj_header(body, name) + packed


def arj_archive(*members: bytes) -> bytes:
    return arj_main() + b"".join(members) + b"\x60\xea\x00\x00"


def test_arj_stored(tmp_path):
    p = tmp_path / "a.arj"
    p.write_bytes(arj_archive(arj_file(b"dir/one.txt", b"hello arj", 0), arj_file(b"two", b"x" * 300, 0)))
    ctx = run(la.Arj(), p)
    assert content(ctx, "dir/one.txt") == b"hello arj" and ctx.entries["two"].size == 300
    assert not ctx.warnings


def test_arj_method4_literals_roundtrip(tmp_path):
    data = b"ARJ fastest mode literals"
    bits = "".join("0" + format(b, "08b") for b in data)
    bits += "0" * (-len(bits) % 8)
    packed = int(bits, 2).to_bytes(len(bits) // 8, "big")
    p = tmp_path / "f.arj"
    p.write_bytes(arj_archive(arj_file(b"f.txt", data, 4, packed)))
    ctx = run(la.Arj(), p)
    assert content(ctx, "f.txt") == data


def test_arj_bad_crc_not_stored(tmp_path):
    p = tmp_path / "b.arj"
    p.write_bytes(arj_archive(arj_file(b"f.txt", b"abc", 4, b"\x00\x00", crc=123)))
    ctx = run(la.Arj(), p)
    assert ctx.entries["f.txt"].kind == "other" and ctx.warnings


def test_arj_garbled_reported(tmp_path):
    body = bytes([30, 11, 1, 0, 1, 0, 0, 0]) + struct.pack("<IIIIHHH", 0, 3, 3, 0, 0, 0, 0)
    p = tmp_path / "e.arj"
    p.write_bytes(arj_main() + arj_header(body, b"s") + b"abc" + b"\x60\xea\x00\x00")
    ctx = run(la.Arj(), p)
    assert ctx.entries["s"].kind == "other" and any("encrypted" in w for w in ctx.warnings)


def test_arj_traversal_and_truncation(tmp_path):
    p = tmp_path / "t.arj"
    p.write_bytes(arj_archive(arj_file(b"../../evil", b"x", 0)))
    ctx = run(la.Arj(), p)
    assert all(".." not in k.split("/") for k in ctx.entries)
    full = arj_archive(arj_file(b"f", b"y" * 100, 0))
    q = tmp_path / "cut.arj"
    q.write_bytes(full[:len(full) - 60])
    try:
        run(la.Arj(), q)
    except AssertionError:
        pass


# ---- dump ------------------------------------------------------------------------------------------------
def test_dump_volume_reported(tmp_path):
    rec = bytearray(1024)
    struct.pack_into("<iiiiiii", rec, 0, 1, 1700000000, 0, 1, 0, 0, 60012)
    struct.pack_into("<I", rec, 676 + 0, 0)
    rec[676:676 + 4] = b"root"
    rec[676 + 20:676 + 25] = b"/home"
    words = struct.unpack("<256i", bytes(rec))
    struct.pack_into("<i", rec, 28, (84446 - sum(words)) & 0xFFFFFFFF if False else ((84446 - sum(words) + 2**31) % 2**32) - 2**31)
    assert sum(struct.unpack("<256i", bytes(rec))) & 0xFFFFFFFF == 84446
    p = tmp_path / "x.dump"
    p.write_bytes(bytes(rec) + bytes(4096))
    ctx = run(la.DumpVolume(), p)
    assert ctx.meta["dump"]["filesys"] == "/home" and ctx.entries["dump-volume"].kind == "other"
