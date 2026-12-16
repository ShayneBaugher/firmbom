"""squashfs 1.0: the pure-Python reader (handlers/squashfs_v1.py) against images written by the squashfs 1.3r3
mksquashfs and against two images written by another party (the unblob test set). Fixtures: tests/fixtures/fs3/README.md.
"""

from __future__ import annotations

import hashlib
import random
import struct
import time
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "fs3"
HOSTILE_BUDGET_S = 20.0


def _manifest() -> dict[str, tuple[str, str]]:
    out = {}
    for line in (FIX / "sq1_manifest.txt").read_text().splitlines():
        rel, kind, _mode, rest = line.split(" ", 3)
        out[rel] = (kind, rest)
    return out


def _entries(tree) -> dict[str, tuple[str, str]]:
    got = {}
    for n in tree.nodes:
        if n.root is None or n.rel is None:
            continue
        rel = n.rel.lstrip("/")
        if n.kind == "file":
            got[rel] = ("file", hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest())
        elif n.kind == "symlink":
            got[rel] = ("link", n.link_target)
        else:
            got[rel] = (n.kind, "")
    return got


@pytest.mark.parametrize("name", ["sq1_le.sqsh", "sq1_be.sqsh", "sq1_be_check.sqsh", "sq1_le_plain.sqsh"])
def test_tree_matches_the_source_tree(tmp_path, name):
    tree = Extractor(tmp_path / "w").scan(FIX / name)
    assert tree.nodes[0].fmt == "squashfs"
    assert tree.stats.errors == [] and tree.stats.unextracted_containers == []
    got = _entries(tree)
    man = _manifest()
    assert set(got) == set(man)
    for rel, (kind, rest) in man.items():
        g_kind, g_rest = got[rel]
        if kind in ("file", "link"):
            assert (g_kind, g_rest) == (kind, rest), rel
        elif kind == "dir":
            assert g_kind == "dir", rel
        else:  # device, fifo, socket: kept as non-file entries
            assert g_kind not in ("file", "dir", "symlink"), rel


@pytest.mark.parametrize("name,hashes", [
    ("sq1_real_le.bin", {"apple.txt": "303980bcb9e9", "banana.txt": "5a81483d96b0", "cherry.txt": "86baf3529da5"}),
    ("sq1_real_be.bin", {"apple.txt": "303980bcb9e9", "banana.txt": "5a81483d96b0", "cherry.txt": "86baf3529da5"}),
])
def test_images_written_by_another_party(tmp_path, name, hashes):
    tree = Extractor(tmp_path / "w").scan(FIX / name)
    got = _entries(tree)
    assert {k: v[1][:12] for k, v in got.items() if v[0] == "file"} == hashes


def test_embedded_in_a_vendor_blob(tmp_path):
    img = tmp_path / "fw.bin"
    img.write_bytes(b"VENDOR-HEADER" * 40 + (FIX / "sq1_be.sqsh").read_bytes() + bytes(300))
    tree = Extractor(tmp_path / "w").scan(img)
    files = [n.rel for n in tree.nodes if n.kind == "file" and n.rel]
    assert any(p.endswith("etc/hostname") for p in files), files


# ----------------------------------------------------------------- hostile input

def _scan_timed(tmp_path, data: bytes, name="h.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    t0 = time.monotonic()
    tree = Extractor(tmp_path / ("w-" + name)).scan(p)
    assert time.monotonic() - t0 < HOSTILE_BUDGET_S
    return tree


@pytest.mark.parametrize("cut", [60, 100, 150, 190])
def test_truncated_image_is_reported_not_crashed(tmp_path, cut):
    data = (FIX / "sq1_real_le.bin").read_bytes()[:cut]
    _scan_timed(tmp_path, data)


def test_flipped_bytes_never_hang(tmp_path):
    base = bytearray((FIX / "sq1_real_be.bin").read_bytes()[:256])
    rng = random.Random(5)
    for i in range(6):
        data = bytearray(base)
        for _ in range(6):
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        _scan_timed(tmp_path, bytes(data), f"f{i}.bin")


def test_absurd_header_fields(tmp_path):
    base = bytearray((FIX / "sq1_real_le.bin").read_bytes())
    for off, fmt, val in [(4, "<I", 0xFFFFFFFF), (8, "<I", 0xFFFFFFFF), (20, "<I", 0xFFFFFF00), (24, "<I", 3),
                          (32, "<H", 3), (34, "<H", 40), (43, "<Q", 0xFFFFFFFFFFFFFFFF), (43, "<Q", 0x7FFF0000)]:
        data = bytearray(base)
        struct.pack_into(fmt, data, off, val)
        _scan_timed(tmp_path, bytes(data), f"a{off}-{val}.bin")


def test_huge_file_size_claim_is_bounded(tmp_path):
    """A file inode claiming 4 GiB: its block list is bounded and the data read fails quickly."""
    from firmbom.extract.handlers import squashfs_v1 as sq
    data = bytearray((FIX / "sq1_real_le.bin").read_bytes())
    # the real sample's inode table is one zlib block; rebuild it uncompressed with a huge file_size
    inode = bytearray(zlib_decompress(data, 0x47))
    struct.pack_into("<I", inode, 11, 0xFFFFFFF0)
    blk = struct.pack("<H", 0x8000 | len(inode)) + bytes(inode)
    rebuilt = bytearray(data[:0x47]) + blk + data[0x80:]
    delta = len(blk) - (0x80 - 0x47)
    struct.pack_into("<I", rebuilt, 24, 0x80 + delta)
    struct.pack_into("<I", rebuilt, 8, len(rebuilt))
    sb = sq.parse_v1_superblock(bytes(rebuilt[:51]), len(rebuilt))
    assert sb.dir_table == 0x80 + delta
    _scan_timed(tmp_path, bytes(rebuilt), "huge.bin")


def zlib_decompress(data, off):
    import zlib
    n = struct.unpack_from("<H", data, off)[0] & 0x7FFF
    return zlib.decompress(bytes(data[off + 2:off + 2 + n]))


def test_random_data_with_the_magic_is_not_squashfs(tmp_path):
    rng = random.Random(9)
    data = bytearray(rng.randbytes(20000))
    data[:4] = b"hsqs"
    struct.pack_into("<HH", data, 28, 1, 0)
    tree = _scan_timed(tmp_path, bytes(data))
    assert not any(n.fmt == "squashfs" and n.kind == "file" and n.rel for n in tree.nodes)


def test_inode_chain_loop_does_not_hang(tmp_path):
    """The root directory listing naming the root again must be cut as a loop."""
    from firmbom.extract.handlers import squashfs_v1 as sq
    data = bytearray((FIX / "sq1_real_le.bin").read_bytes())
    inode = bytearray(zlib_decompress(data, 0x47))
    # entry 1 (apple.txt, an inode at offset 0) -> make the first entry point at the root inode (offset 0x33)
    dir_raw = bytearray(zlib_decompress(data, 0x80)) if data[0x81] & 0x80 == 0 else bytearray(data[0x82:0x82 + 42])
    struct.pack_into("<H", dir_raw, 4, 0x33 | (1 << 13) << 0)  # offset 0x33, type 1 (dir) - the root itself
    blk_i = struct.pack("<H", 0x8000 | len(inode)) + bytes(inode)
    blk_d = struct.pack("<H", 0x8000 | len(dir_raw)) + bytes(dir_raw)
    rebuilt = bytearray(data[:0x47]) + blk_i
    dir_at = len(rebuilt)
    rebuilt += blk_d + bytes(64)
    struct.pack_into("<I", rebuilt, 24, dir_at)
    struct.pack_into("<I", rebuilt, 8, len(rebuilt))
    sq.parse_v1_superblock(bytes(rebuilt[:51]), len(rebuilt))
    _scan_timed(tmp_path, bytes(rebuilt), "loop.bin")
