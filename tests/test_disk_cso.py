"""CSO (deflate) and ZSO (LZ4) images written by ``fixtures/fs2/build/mkcso.py`` (our own writer from the CISO format
description; the ZSO blocks were also decoded with the lz4 library to check the block format): the rebuilt disc must
equal the source (sha256). Not verified against files made by ciso / maxcso."""

from __future__ import annotations

import lzma
import random
import struct

import pytest

from firmbom.extract.handlers import disk_cso as Z
from test_fs_sparse import FIX, SparseImage, direct, from_bytes

SHA = (FIX / "disk.raw.sha256").read_text().split()[0]


def img(name):
    return from_bytes(lzma.decompress((FIX / f"{name}.xz").read_bytes()))


def run(tmp_path, monkeypatch, i):
    return direct(tmp_path, Z.Cso(), i, monkeypatch, Z)


@pytest.mark.parametrize("name,codec", [("iso-a0.cso", "deflate"), ("iso-a2.cso", "deflate"), ("iso.zso", "lz4")])
def test_cso_zso_rebuild_the_source(name, codec, tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, img(name))
    assert got["disc.iso"] == ("file", SHA) and not ctx.warnings
    assert ctx.meta["cso"]["codec"] == codec and ctx.meta["cso"]["block_size"] == 2048


def test_lz4_block_decoder_edge_cases():
    assert Z.lz4_block(b"\x30abc", 3) == b"abc"
    assert Z.lz4_block(b"\x11a\x01\x00" + b"\x10b", 7) == b"aaaaaab"  # overlapping copy
    for bad, size in ((b"\x11a\x00\x00", 6), (b"\x11a\x05\x00", 6), (b"\x30ab", 3), (b"\xf0", 15), (b"\x30abc", 2)):
        with pytest.raises(ValueError):
            Z.lz4_block(bad, size)


def test_damaged_blocks_are_zeroed_and_reported(tmp_path, monkeypatch):
    for name in ("iso-a0.cso", "iso.zso"):
        i = img(name)
        i.patch(24 + 4 * 6145 + 700, b"\xFF" * 64)  # inside the compressed data
        ctx, got = run(tmp_path / name, monkeypatch, i)
        assert any("damaged" in w for w in ctx.warnings) and got["disc.iso"][1] != SHA


def test_truncated_image_zeroes_the_missing_blocks(tmp_path, monkeypatch):
    i = img("iso-a0.cso")
    ctx, got = run(tmp_path, monkeypatch, i.copy(i.size // 2 + 100))
    assert any("damaged" in w for w in ctx.warnings) and ctx.entries["disc.iso"].size == 12 << 20


def test_absurd_headers_and_random_data_are_rejected():
    base = img("iso-a0.cso")
    for off, val, fmt in ((4, 30, "<I"), (8, 0, "<Q"), (16, 3000, "<I"), (20, 9, "<B"), (21, 40, "<B"), (8, 1 << 45, "<Q")):
        bad = base.copy(base.size)
        bad.patch(off, struct.pack(fmt, val))
        assert Z.Cso().probe(bad, 0, bad.size) is None, (off, val)
    rnd = random.Random(3)
    data = b"CISO" + struct.pack("<IQIBB2x", 24, 1 << 20, 2048, 1, 0) + bytes(rnd.getrandbits(8) for _ in range(5000))
    s = SparseImage(len(data))
    s.patch(0, data)
    assert Z.Cso().probe(s, 0, len(data)) is None
