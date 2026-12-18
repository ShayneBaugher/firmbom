"""LZO1X-RLE decoder (handlers/fs10_lzorle.py), checked on clusters the Ubuntu 6.8 kernel compressed (f2fs lzo-rle)."""

from __future__ import annotations

import hashlib
import json
import lzma
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import f2fs, fs10_lzorle

FIX = Path(__file__).parent / "fixtures" / "fs10"


def test_f2fs_lzorle_volume_equals_the_source_tree(tmp_path, monkeypatch):
    orig = f2fs.decompress_cluster
    seen = {"rle": 0}

    def patched(alg, data, size):
        if alg == 3:
            try:
                out = fs10_lzorle.decompress(data, size)
            except fs10_lzorle.LzoError as ex:
                raise f2fs._Bad(f"lzo-rle cluster does not decode: {ex}") from ex
            if len(out) != size:
                raise f2fs._Bad("lzo-rle cluster has the wrong size")
            seen["rle"] += 1
            return out
        return orig(alg, data, size)

    monkeypatch.setattr(f2fs, "decompress_cluster", patched)
    p = tmp_path / "v.img"
    p.write_bytes(lzma.decompress((FIX / "f2fs_lzorle.img.xz").read_bytes()))
    tree = Extractor(tmp_path / "w", isolate=False).scan(p)
    want = json.loads((FIX / "f2fs_lzorle_expect.json").read_text())
    got = {n.path[len("v.img/"):]: n for n in tree.nodes if n.path.startswith("v.img/")}
    for rel, w in want.items():
        if w[0] == "file":
            assert hashlib.sha256(tree.blob_path(got[rel]).read_bytes()).hexdigest() == w[1], rel
    assert seen["rle"] > 20
    warns = " ".join(str(x) for n in tree.nodes for x in n.meta.get("warnings", []))
    assert "does not decode" not in warns


END = bytes([0x11, 0, 0])


def test_hand_built_streams():
    # literal run of 5 bytes (first byte 17 + 5), then a match, then the end marker
    lit = bytes([17 + 5]) + b"hello"
    assert fs10_lzorle.decompress(lit + END, 100) == b"hello"
    # M2 match: length 4 (t >> 5 == 3), distance 5 (the start of "hello")
    t = (3 << 5) | (((5 - 1) & 7) << 2)
    b1 = (5 - 1) >> 3
    assert fs10_lzorle.decompress(lit + bytes([t, b1]) + END, 100) == b"hellohell"
    # RLE: version byte 1, then 0x18 | (len-4 & 7), 0xFC, 0xFF, (len-4) >> 3 : 1000 zeros
    run = 1000 - 4
    rle = bytes([17, 1]) + bytes([17 + 3]) + b"abc" + bytes([0x18 | (run & 7), 0xFC, 0xFF, run >> 3]) + END
    assert fs10_lzorle.decompress(rle, 2000) == b"abc" + bytes(1000)
    # without the version byte the same bytes are an M4 instruction, not a zero run
    plain = bytes([17 + 3]) + b"abc" + bytes([0x18 | (run & 7), 0xFC, 0xFF, run >> 3]) + END
    with pytest.raises(fs10_lzorle.LzoError):
        fs10_lzorle.decompress(plain, 100000)


@pytest.mark.parametrize("stream", [b"", b"\x11\x01", bytes([17 + 5]) + b"hel", bytes([17 + 5]) + b"hello",
                                    bytes([17 + 5]) + b"hello" + END + b"x", bytes([0x40, 0xFF, 0x11, 0, 0])])
def test_malformed_streams_raise_only_lzo_error(stream):
    with pytest.raises(fs10_lzorle.LzoError):
        fs10_lzorle.decompress(stream, 1 << 16)


def test_output_limit_and_random_input_never_run_away():
    rle = bytes([17, 1]) + bytes([17 + 3]) + b"abc" + bytes([0x1F, 0xFC, 0xFF, 0xFF]) + END
    with pytest.raises(fs10_lzorle.LzoError):
        fs10_lzorle.decompress(rle, 100)
    rnd = random.Random(2)
    for _ in range(300):
        blob = bytes(rnd.randrange(256) for _ in range(rnd.randrange(3, 200)))
        try:
            out = fs10_lzorle.decompress(blob, 4096)
            assert len(out) <= 4096
        except fs10_lzorle.LzoError:
            pass


def test_round_trip_against_the_lzo_library_for_plain_streams():
    lzallright = pytest.importorskip("lzallright")
    rnd = random.Random(9)
    data = b"".join(bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 60))) + b"abcdefgh" * rnd.randrange(1, 30)
                    for _ in range(80))
    comp = lzallright.LZOCompressor().compress(data)
    assert fs10_lzorle.decompress(bytes(comp), len(data) + 10) == data
    assert struct.calcsize("<H") == 2


@pytest.mark.xfail(reason="erofs.py (u2/android scope) reports chunk-based files without an index table; patch in docs/lanes/fs10.md",
                   strict=False)
def test_erofs_plain_chunk_format_files_are_read(tmp_path):
    p = tmp_path / "v.img"
    p.write_bytes(lzma.decompress((FIX / "erofs_chunk_plain.img.xz").read_bytes()))
    tree = Extractor(tmp_path / "w").scan(p)
    want = json.loads((FIX / "erofs_chunk_plain_expect.json").read_text())
    got = {n.path[len("v.img/"):]: n for n in tree.nodes if n.path.startswith("v.img/")}
    for rel, w in want.items():
        if w[0] == "file":
            assert hashlib.sha256(tree.blob_path(got[rel]).read_bytes()).hexdigest() == w[1], rel
