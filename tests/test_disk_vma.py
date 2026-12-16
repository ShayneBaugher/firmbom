"""Proxmox VMA archives written by ``fixtures/fs2/build/mkvma.py`` (own writer made from pve-qemu's vma.h and vma
reader: header MD5, blob table, extent MD5s, block masks). Two devices (the 12 MiB ext4 and a small EFI vars disk) and
two configuration files. NOT verified against an archive written by vzdump."""

from __future__ import annotations

import hashlib
import lzma
import random
import struct

from firmbom.extract.handlers import disk_vma as V
from test_fs_sparse import FIX, SparseImage, direct, from_bytes

SHA = (FIX / "disk.raw.sha256").read_text().split()[0]
EFI = hashlib.sha256(b"Acme-EFI-vars\n" * 100 + bytes(70000) + b"tail").hexdigest()


def vma():
    return from_bytes(lzma.decompress((FIX / "vma-2dev.vma.xz").read_bytes()))


def run(tmp_path, monkeypatch, img):
    return direct(tmp_path, V.Vma(), img, monkeypatch, V)


def test_vma_rebuilds_both_devices_and_the_config(tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, vma())
    assert got["drive-scsi0.raw"] == ("file", SHA) and got["drive-efidisk0.raw"] == ("file", EFI)
    assert got["config/qemu-server.conf"][0] == "file" and "config/firewall_100.fw" in got and not ctx.warnings
    assert ctx.meta["vma"]["devices"] == {"drive-scsi0": 12 << 20, "drive-efidisk0": 71404}


def test_vma_header_checksum_and_extent_damage(tmp_path, monkeypatch):
    img = vma()
    img.patch(100, b"\xAA")  # reserved area: the header MD5 no longer matches
    assert V.Vma().probe(img, 0, img.size) is None
    img = vma()
    hdr = struct.unpack_from(">I", _read(img, 56, 4))[0]
    img.patch(hdr + 512 + 20, b"\x01")  # inside the data of the first extent; header MD5 still right
    ctx, got = run(tmp_path / "a", monkeypatch, img)
    assert got["drive-scsi0.raw"][1] != SHA and not ctx.warnings  # data is not checksummed in VMA
    img = vma()
    img.patch(hdr + 30, b"\x01")  # extent header uuid / md5 area
    ctx, got = run(tmp_path / "b", monkeypatch, img)
    assert any("damaged" in w for w in ctx.warnings) and got["drive-scsi0.raw"][1] != SHA


def test_vma_truncated_archive_reports_and_zero_fills(tmp_path, monkeypatch):
    img = vma()
    ctx, got = run(tmp_path, monkeypatch, img.copy(img.size // 2))
    assert any("cut off" in w or "damaged" in w for w in ctx.warnings) and got["drive-scsi0.raw"][1] != SHA


def test_vma_random_data_and_bad_geometry_are_rejected():
    base = vma()
    for off, val, fmt in ((4, 2, ">I"), (48, 100, ">I"), (56, 100, ">I"), (56, 1 << 30, ">I")):
        bad = vma()
        bad.patch(off, struct.pack(fmt, val))
        assert V.Vma().probe(bad, 0, bad.size) is None, (off, val)
    rnd = random.Random(5)
    data = V.MAGIC + bytes(rnd.getrandbits(8) for _ in range(20000))
    s = SparseImage(len(data))
    s.patch(0, data)
    assert V.Vma().probe(s, 0, len(data)) is None
    assert base.size > 0


def _read(img, pos, n):
    img.seek(pos)
    return img.read(n)
