"""Round 5, u5/real: a volume that ends a little short of its partition is one file system, not a flash dump."""

from __future__ import annotations

import gzip
import zlib
from pathlib import Path

from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "real5"


def _fat() -> bytes:
    return gzip.decompress((FIX / "fat-with-tail.img.gz").read_bytes())


def _nodes(tmp_path: Path, data: bytes):
    p = tmp_path / "part.img"
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}


def test_fat_volume_with_a_partition_tail_is_opened_in_place(tmp_path: Path):
    data = _fat()
    assert len(data) == 8016 * 1024  # volume 8,192,000 bytes, then 16,384 bytes of alignment padding
    r, nodes = _nodes(tmp_path, data)
    assert "HELLO.TXT" in nodes  # a direct member, not under a carved "@0x0.fat" child
    assert not any("@0x" in p for p in nodes)
    assert not r.tree.stats.limits_hit


def _scan_stats(tmp_path: Path, data: bytes):
    p = tmp_path / "esp.img"
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, r.tree.nodes[0]


def test_empty_fat_volume_is_opened_not_reported_unreadable(tmp_path: Path):
    data = gzip.decompress((FIX / "fat16-empty.img.gz").read_bytes())  # mkfs.vfat -F 16, nothing copied in
    r, root = _scan_stats(tmp_path, data)
    assert root.fmt == "fat" and root.extracted
    assert root.meta["format_info"]["empty_volume"] is True
    assert not r.tree.stats.unextracted_containers


def test_fat_with_a_wiped_root_directory_is_still_reported(tmp_path: Path):
    # the directory is zeroed but the allocation table still has the file's cluster chain: not an empty volume
    data = bytearray(_fat())
    reserved, nfats = int.from_bytes(data[14:16], "little"), data[16]
    fat_size, bps = int.from_bytes(data[22:24], "little"), int.from_bytes(data[11:13], "little")
    root_off = (reserved + nfats * fat_size) * bps
    root_len = int.from_bytes(data[17:19], "little") * 32
    data[root_off:root_off + root_len] = bytes(root_len)
    r, root = _scan_stats(tmp_path, bytes(data))
    assert any("no file could be read" in u["reason"] for u in r.tree.stats.unextracted_containers)


def test_a_tail_larger_than_alignment_is_still_carved(tmp_path: Path):
    data = _fat()
    blob = gzip.compress(bytes(range(256)) * 600, mtime=0)
    data = data + b"\0" * 4096 + blob + b"\0" * 64
    # 150 KiB of tail on a 8.2 MB image is more than 1/256 of it: the image is a dump with something after the volume
    data += zlib.compress(b"x")  # keep the tail from being all padding
    data = data + bytes(150 * 1024)
    r, nodes = _nodes(tmp_path, data)
    assert any(n.fmt == "gzip" for n in nodes.values())


def test_firmware_vblock_is_named_not_read_as_a_kernel(tmp_path: Path):
    # VBLOCK_A cut from a public Chrome OS recovery image's firmware (bios-elm.ro-8438-140-0.rw-8438-257-0.bin @0x200000)
    p = tmp_path / "vblock.bin"
    p.write_bytes((FIX / "cros-fw-vblock.bin").read_bytes())
    r = scan(p, tmp_path / "w", isolate=False)
    root = r.tree.nodes[0]
    info = root.meta["format_info"]["chromeos_kernel"]
    assert info["kind"] == "firmware vblock" and info["firmware_version"] == 3
    assert info["subkey_algorithm"] == "RSA4096-sha256"
    assert not root.meta.get("warnings")
    assert {n.path.rsplit("/", 1)[-1] for n in r.tree.nodes[1:]} == {"keyblock.bin", "preamble.bin"}
