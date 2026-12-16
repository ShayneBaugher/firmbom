"""Parallels image made by ``qemu-img convert -O parallels`` (qemu 8.2, "WithouFreSpacExt", 1 MiB clusters) from a
12 MiB ext4: the raw disk rebuilt must be byte-identical to the source. The older "WithoutFreeSpace" magic (BAT in
sectors) is handled from the format notes only and is not verified on a real sample."""

from __future__ import annotations

import random
import struct

from firmbom.extract.handlers import disk_parallels as P
from test_fs_sparse import FIX, SparseImage, direct, load_xz

SHA = (FIX / "disk.raw.sha256").read_text().split()[0]


def run(tmp_path, monkeypatch, img):
    return direct(tmp_path, P.Parallels(), img, monkeypatch, P)


def test_parallels_rebuilds_the_source_disk(tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, load_xz("parallels"))
    assert got["disk.raw"] == ("file", SHA) and not ctx.warnings
    assert ctx.meta["parallels"]["cluster_size"] == 1 << 20 and ctx.meta["parallels"]["extended_offsets"]


def test_parallels_unclean_marker_and_missing_clusters(tmp_path, monkeypatch):
    img = load_xz("parallels")
    img.patch(44, struct.pack("<I", P.INUSE))
    ctx, got = run(tmp_path / "a", monkeypatch, img)
    assert any("cleanly" in w for w in ctx.warnings) and got["disk.raw"] == ("file", SHA)
    ctx, got = run(tmp_path / "b", monkeypatch, load_xz("parallels").copy(2 << 20))
    assert any("outside the file" in w for w in ctx.warnings) and got["disk.raw"][1] != SHA


def test_parallels_old_magic_uses_sector_units(tmp_path, monkeypatch):
    """A synthetic WithoutFreeSpace image: 2 clusters of 8 sectors, the BAT counts sectors."""
    h = bytearray(64)
    h[:16] = P.MAGIC_V1
    struct.pack_into("<IIIIIQII", h, 16, 2, 1, 1, 8, 2, 16, 0, 0)
    bat = struct.pack("<II", 0, 16)  # cluster 0 unallocated, cluster 1 at sector 16
    img = SparseImage(16 * 512 + 4096)
    img.patch(0, bytes(h) + bat)
    img.patch(16 * 512, b"\xAB" * 4096)
    ctx, got = run(tmp_path, monkeypatch, img)
    assert got["disk.raw"][0] == "file"
    out = ctx.entries["disk.raw"]
    assert out.size == 8192 and not ctx.warnings


def test_parallels_absurd_geometry_and_random_data():
    img = load_xz("parallels")
    for off, val, fmt in ((16, 3, "<I"), (28, 0, "<I"), (32, 0, "<I"), (36, 0, "<Q")):
        bad = img.copy()
        bad.patch(off, struct.pack(fmt, val))
        assert P.Parallels().probe(bad, 0, bad.size) is None, (off, val)
    rnd = random.Random(6)
    data = P.MAGIC_V2 + bytes(rnd.getrandbits(8) for _ in range(5000))
    s = SparseImage(len(data))
    s.patch(0, data)
    assert P.Parallels().probe(s, 0, len(data)) is None
