"""QED images made by ``qemu-img convert -O qed`` (qemu 8.2) from a 12 MiB ext4: the raw disk rebuilt from the image
must be byte-identical to the source (sha256), for two cluster / table geometries."""

from __future__ import annotations

import random
import struct

import pytest

from firmbom.extract.handlers import disk_qed as Q
from test_fs_sparse import FIX, SparseImage, direct, load_xz

SHA = (FIX / "disk.raw.sha256").read_text().split()[0]


def run(tmp_path, monkeypatch, img):
    return direct(tmp_path, Q.Qed(), img, monkeypatch, Q)


@pytest.mark.parametrize("name,csize", [("qed-64k", 65536), ("qed-4k", 4096)])
def test_qed_rebuilds_the_source_disk(name, csize, tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, load_xz(name))
    assert got["disk.raw"] == ("file", SHA) and not ctx.warnings
    assert ctx.meta["qed"]["cluster_size"] == csize and ctx.meta["qed"]["virtual_size"] == 12 << 20


def test_qed_truncated_image_reads_missing_clusters_as_zeros(tmp_path, monkeypatch):
    img = load_xz("qed-64k")
    ctx, got = run(tmp_path, monkeypatch, img.copy(img.size // 2))
    assert got["disk.raw"][1] != SHA and any("outside the file" in w for w in ctx.warnings)


def test_qed_backing_file_dirty_flag_and_unknown_features(tmp_path, monkeypatch):
    img = load_xz("qed-64k")
    img.patch(16, struct.pack("<Q", 1 | 2))  # backing file + need-check
    img.patch(60, struct.pack("<I", 5))
    ctx, got = run(tmp_path / "a", monkeypatch, img)
    assert any("backing" in w for w in ctx.warnings) and any("need" in w or "cleanly" in w for w in ctx.warnings)
    img = load_xz("qed-64k")
    img.patch(16, struct.pack("<Q", 0x100))
    ctx, got = run(tmp_path / "b", monkeypatch, img)
    assert got == {"qed-volume": ("other", "")} and any("incompatible" in w for w in ctx.warnings)


def test_qed_absurd_geometry_and_random_data_are_rejected():
    img = load_xz("qed-64k")
    for off, val, fmt in ((4, 3000, "<I"), (8, 0, "<I"), (48, 0, "<Q"), (40, 1 << 40, "<Q")):
        bad = img.copy()
        bad.patch(off, struct.pack(fmt, val))
        assert Q.Qed().probe(bad, 0, bad.size) is None, (off, val)
    rnd = random.Random(2)
    data = b"QED\0" + bytes(rnd.getrandbits(8) for _ in range(5000))
    s = SparseImage(len(data))
    s.patch(0, data)
    assert Q.Qed().probe(s, 0, len(data)) is None


def test_qed_table_entry_pointing_outside_is_zeroed(tmp_path, monkeypatch):
    img = load_xz("qed-64k")
    l1 = struct.unpack_from("<Q", _read(img, 0x10000 + 0, 8))[0]
    assert l1  # the first L1 entry
    img.patch(0x10000, struct.pack("<Q", (1 << 40)))
    ctx, got = run(tmp_path, monkeypatch, img)
    assert any("outside the file" in w for w in ctx.warnings) and got["disk.raw"][1] != SHA


def _read(img, pos, n):
    img.seek(pos)
    return img.read(n)
