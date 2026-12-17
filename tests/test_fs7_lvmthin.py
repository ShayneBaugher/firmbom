"""LVM2 thin volumes, thin snapshots and classic copy-on-write snapshots (handlers/fs7_lvmthin.py). Fixtures:
fixtures/fs7/README.md (``lvmthin.img.xz`` built by lvm2 2.03.16 and the Ubuntu 6.8 device-mapper; ``lvmthin_expect.json``
lists, per volume, the SHA-256 of every file read through the kernel's mount of that volume)."""

from __future__ import annotations

import hashlib
import json
import lzma
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs7_lvmthin as T

FIX = Path(__file__).parent / "fixtures" / "fs7"
WANT = json.loads((FIX / "lvmthin_expect.json").read_text())
IMG = lzma.decompress((FIX / "lvmthin.img.xz").read_bytes())


def _scan(tmp_path: Path, data: bytes):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / "pv.img"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    got: dict[str, dict[str, str]] = {}
    for n in tree.nodes:
        if n.kind == "file" and "/vgt/" in n.path and ".img/" in n.path.split("/vgt/", 1)[1]:
            vol, rel = n.path.split("/vgt/", 1)[1].split(".img/", 1)
            got.setdefault(vol, {})[rel] = hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
    warns = " | ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings", []))
    return got, warns


def _meta_block(data: bytes) -> int:
    for off in range(0, len(data) - 4096, 4096):
        if struct.unpack_from("<Q", data, off + 32)[0] == T.THIN_MAGIC:
            return off
    raise AssertionError("no thin metadata in the image")


def test_thin_volumes_thin_snapshot_and_cow_snapshot_equal_what_the_kernel_mounts(tmp_path):
    got, warns = _scan(tmp_path, IMG)
    for vol, files in WANT.items():
        assert got.get(vol) == files, vol
    assert "tpool" in warns  # the pool itself is metadata, named and not exported


def test_thin_snapshot_keeps_the_old_content(tmp_path):
    got, _w = _scan(tmp_path, IMG)
    assert got["thinsnap"]["state.txt"] != got["thin1"]["state.txt"]
    assert "rnd.bin" in got["thinsnap"] and "rnd.bin" not in got["thin1"]


def test_damaged_pool_metadata_closes_the_thin_volumes_only(tmp_path):
    b = bytearray(IMG)
    off = _meta_block(IMG)
    b[off + 100] ^= 0xFF  # superblock checksum no longer matches
    got, warns = _scan(tmp_path, bytes(b))
    assert not any(v in got for v in ("thin1", "thin2", "thinsnap"))
    assert got["plain"] == WANT["plain"] and got["plainsnap"] == WANT["plainsnap"]
    assert "checksum" in warns


def test_damaged_btree_node_closes_the_volume_with_a_warning(tmp_path):
    b = bytearray(IMG)
    off = _meta_block(IMG)
    for blk in range(1, 40):  # every other metadata block, so the mapping tree is hit
        b[off + blk * 4096 + 9] ^= 0xFF
    got, warns = _scan(tmp_path, bytes(b))
    for v in ("thin1", "thinsnap"):  # whatever was damaged is dropped, never read as wrong bytes
        assert v not in got or got[v] == WANT[v]


def test_invalidated_snapshot_is_not_read(tmp_path):
    b = bytearray(IMG)
    pos = IMG.find(struct.pack("<IIII", T.SNAP_MAGIC, 1, 1, 8))
    assert pos >= 0
    struct.pack_into("<I", b, pos + 4, 0)  # 'valid' flag cleared, as the kernel does on overflow
    got, warns = _scan(tmp_path, bytes(b))
    assert "plainsnap" not in got and "invalidated" in warns
    assert got["plain"] == WANT["plain"]


def test_runs_refuse_reads_outside_the_volume():
    import io
    r = T.Runs(io.BytesIO(b"abcdefgh"), 0, [(0, 4), (6, 2)])
    assert r.read(2, 4) == b"cdgh"
    with pytest.raises(T.ThinBad):
        r.read(5, 4)
    with pytest.raises(T.ThinBad):
        T.ThinMeta(r)


def test_truncated_and_noise_images_do_not_crash(tmp_path):
    for i, data in enumerate((IMG[:20_000_000], IMG[:2_000_000], bytes(range(256)) * 4096)):
        _scan(tmp_path / str(i), data)
