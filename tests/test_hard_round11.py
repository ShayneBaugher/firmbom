"""Hostile-input limits for the round 10 readers (harden lane, round 11): bzip3, SZDD, ext inline data and bigalloc.

Inputs come from the committed fixtures and seeds or are built in process; nothing large is committed. Same helpers and
promises as ``test_hard_round4.py`` (no crash, bounded time and output, no path that leaves the tree)."""

from __future__ import annotations

import gzip
import random
import struct
import time
from pathlib import Path

import pytest
import test_hard_round4 as R4

from firmbom.extract.codecs import CodecError, szdd
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import cod10_bzip3

FIXT = Path(__file__).parent / "fixtures"
SEEDS = FIXT / "hard" / "seeds"


def _seed(handler: str, name: str) -> bytes:
    return gzip.decompress((SEEDS / handler / f"{name}.bin.gz").read_bytes())


def _scan(tmp: Path, data: bytes, name: str):
    p = tmp / name
    p.write_bytes(data)
    t = time.time()
    tree = Extractor(tmp / "w", isolate=False).scan(p)
    return tree, time.time() - t


# ---- bzip3 -----------------------------------------------------------------------------------------------------


def test_bzip3_file_cut_inside_the_model_byte_of_a_block_is_typed(tmp_path):
    """bench.fuzzall round 11 (seed 1): block header says 45 bytes, the file ends after 8 (no model byte): IndexError."""
    data = (FIXT / "hard" / "found" / "bzip3-cut-model.bin").read_bytes()
    with open(tmp_path / "x", "wb") as f:
        f.write(data)
    with open(tmp_path / "x", "rb") as f:
        r = cod10_bzip3.Bzip3Open().probe(f, 0, len(data))  # must not raise
    assert r is None or r.length is None or r.length <= len(data)
    tree, secs = _scan(tmp_path, data, "cut.bz3")
    R4.check(tree, secs, "bzip3 cut model byte")


@pytest.mark.parametrize("osize", [1 << 20, 4 << 20, (4 << 20) + 1])
def test_bzip3_block_with_random_body_claiming_megabytes_ends_fast(tmp_path, osize):
    rnd = random.Random(osize)
    body = struct.pack("<I", 0) + struct.pack("<i", 5) + b"\x00" + bytes(rnd.randrange(256) for _ in range(64))
    data = b"BZ3v1" + struct.pack("<I", 1 << 22) + struct.pack("<II", len(body), osize) + body
    tree, secs = _scan(tmp_path, data, "claim.bz3")
    R4.check(tree, secs, f"bzip3 claiming {osize}", limit=20.0)


def test_bzip3_chain_of_thousands_of_tiny_block_headers_is_walked_in_time(tmp_path):
    blk = struct.pack("<II", 8 + 3, 3) + struct.pack("<I", 0) + struct.pack("<i", -1) + b"abc"
    data = b"BZ3v1" + struct.pack("<I", 1 << 22) + blk * 20000
    tree, secs = _scan(tmp_path, data, "chain.bz3")
    R4.check(tree, secs, "bzip3 20000 stored blocks", limit=40.0)


# ---- SZDD ------------------------------------------------------------------------------------------------------


def _reference_szdd(data: bytes, out_size: int) -> tuple[bytes, int]:
    """The plain byte-at-a-time LZSS decoder the slice copy replaced."""
    win = bytearray(b" " * 4096)
    wpos, out, i = 4080, bytearray(), 0
    while len(out) < out_size:
        if i >= len(data):
            raise CodecError("cut")
        ctrl = data[i]
        i += 1
        for bit in range(8):
            if len(out) >= out_size:
                break
            if ctrl >> bit & 1:
                if i >= len(data):
                    raise CodecError("cut")
                b = data[i]
                i += 1
                out.append(b)
                win[wpos] = b
                wpos = (wpos + 1) & 4095
                continue
            if i + 2 > len(data):
                raise CodecError("cut")
            b0, b1 = data[i], data[i + 1]
            i += 2
            pos = b0 | (b1 & 0xF0) << 4
            for k in range((b1 & 15) + 3):
                b = win[(pos + k) & 4095]
                out.append(b)
                win[wpos] = b
                wpos = (wpos + 1) & 4095
            if len(out) > out_size:
                raise CodecError("past")
    return bytes(out), i


@pytest.mark.parametrize("seed", range(12))
def test_szdd_slice_copy_equals_the_byte_loop_on_random_streams(seed):
    rnd = random.Random(seed)
    data = bytes(rnd.randrange(256) for _ in range(rnd.randrange(50, 6000)))
    for out_size in (10, 500, 4000, 20000, 60000):
        try:
            want = _reference_szdd(data, out_size)
        except CodecError:
            want = None
        try:
            got = szdd.decompress(data, out_size)
        except CodecError:
            got = None
        assert got == want


def test_szdd_decoder_reports_progress_so_a_budget_can_stop_it():
    body = (b"\x00" + b"\x00\xff" * 8) * 6000  # matches of 18 bytes from window offset 0
    calls = []

    def stop():
        calls.append(1)
        if len(calls) == 3:
            raise RuntimeError("stopped")
    with pytest.raises(RuntimeError):
        szdd.decompress(body, len(body) // 17 * 8 * 18, progress=stop)
    assert len(calls) == 3


def test_szdd_at_its_ratio_ceiling_ends_in_time(tmp_path):
    n = 1 << 20  # 1 MiB of 9:1 matches: about 9 MiB out
    body = (b"\x00" + b"\x00\xff" * 8) * (n // 17)
    out = len(body) // 17 * 8 * 18
    data = b"SZDD\x88\xf0\x27\x33A_" + struct.pack("<I", out) + body
    tree, secs = _scan(tmp_path, data, "b.ex_")
    R4.check(tree, secs, "szdd 9:1", limit=40.0)


@pytest.mark.parametrize("what", ["huge", "zero", "over"])
def test_szdd_absurd_size_fields_are_refused(tmp_path, what):
    body = b"\xff" + b"abcdefgh"
    size = {"huge": 0xFFFFFFFF, "zero": 0, "over": 8 * 9 + 9}[what]
    data = b"SZDD\x88\xf0\x27\x33A_" + struct.pack("<I", size) + body
    tree, secs = _scan(tmp_path, data, "c.ex_")
    R4.check(tree, secs, f"szdd size {what}")
    assert not any(n.fmt == "text" and (n.size or 0) > 1 << 20 for n in tree.nodes)


# ---- ext inline data and bigalloc ------------------------------------------------------------------------------


EXT_SEEDS = ["inline", "inline-bigalloc"]


def _inline_inodes(img: bytes, block: int = 4096) -> list[int]:
    """Byte offsets of every inode of an image written with 256-byte inodes whose flags carry inline_data."""
    out = []
    for off in range(0, min(len(img), 1 << 20), 256):
        mode, = struct.unpack_from("<H", img, off)
        flags, = struct.unpack_from("<I", img, off + 32)
        if mode and flags & 0x10000000 and mode & 0xF000 in (0x8000, 0x4000, 0xA000):
            out.append(off)
    return out


@pytest.mark.parametrize("seed", EXT_SEEDS)
def test_ext_inline_seed_images_are_read(tmp_path, seed):
    tree, secs = _scan(tmp_path, _seed("ext", seed), "e.img")
    R4.check(tree, secs, f"ext {seed}")
    sizes = sorted(n.size for n in tree.nodes if n.kind == "file" and n.parent is not None and n.size)
    assert 3000 in sizes and 70 in sizes


@pytest.mark.parametrize("seed", EXT_SEEDS)
def test_ext_inline_files_claiming_the_largest_inline_size_stay_bounded(tmp_path, seed):
    img = bytearray(_seed("ext", seed))
    nodes = _inline_inodes(img)
    assert nodes
    for off in nodes:
        if img[off + 1] & 0xF0 == 0x80:  # regular file
            struct.pack_into("<I", img, off + 4, (16 << 20) - 1)
    tree, secs = _scan(tmp_path, bytes(img), "big.img")
    R4.check(tree, secs, f"ext {seed} sizes 16 MiB", limit=60.0)


@pytest.mark.parametrize("seed", EXT_SEEDS)
def test_ext_inline_files_claiming_terabytes_are_refused(tmp_path, seed):
    img = bytearray(_seed("ext", seed))
    for off in _inline_inodes(img):
        if img[off + 1] & 0xF0 == 0x80:
            struct.pack_into("<I", img, off + 4, 0xFFFFFFFF)
            struct.pack_into("<I", img, off + 108, 0x7FFF)
    tree, secs = _scan(tmp_path, bytes(img), "huge.img")
    R4.check(tree, secs, f"ext {seed} sizes terabytes", limit=60.0)


@pytest.mark.parametrize("seed", EXT_SEEDS)
def test_ext_inline_mutants_never_crash(tmp_path, seed):
    base = _seed("ext", seed)
    spots = _inline_inodes(base)
    rnd = random.Random(11)
    for i in range(24):
        img = bytearray(base)
        for _ in range(rnd.randrange(1, 6)):
            p = rnd.choice(spots) + rnd.randrange(256)
            k = rnd.randrange(3)
            if k == 0:
                img[p] = rnd.randrange(256)
            elif k == 1 and p + 4 <= len(img):
                img[p:p + 4] = rnd.randrange(1 << 32).to_bytes(4, "little")
            else:
                img[p:p + 2] = b"\xff\xff"
        d = tmp_path / f"m{i}"
        d.mkdir()
        tree, secs = _scan(d, bytes(img), "m.img")
        R4.check(tree, secs, f"ext {seed} mutant {i}", limit=60.0)
