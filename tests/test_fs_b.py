"""Tests for the fs_b handlers: jffs2, UBI, UBIFS, FAT, ISO9660 and yaffs2.

Fixtures are described in tests/fixtures/fs_b/README.md. Positive tests run the full Extractor;
hostile tests check that a scan of damaged or random input never raises and finishes quickly.
"""

from __future__ import annotations

import gzip
import random
import shutil
import struct
import time
from io import BytesIO
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs_b

FIX = Path(__file__).parent / "fixtures" / "fs_b"
TREE = FIX / "tree"
HOSTNAME = b"firmbom-fixture\n"
LONG_NAME = "A_very_long_filename_for_fat_test.txt"
LONG_CONTENT = b"long name content\n"
SCAN_BUDGET_S = 60.0


def _image(tmp_path: Path, name: str) -> Path:
    """Return a path to the fixture, gunzipping .gz fixtures into tmp_path."""
    src = FIX / name
    if name.endswith(".gz"):
        dst = tmp_path / name[:-3]
        with gzip.open(src, "rb") as a, open(dst, "wb") as b:
            shutil.copyfileobj(a, b)
        return dst
    return src


def _scan(tmp_path: Path, img: Path):
    return Extractor(tmp_path / "work").scan(img)


def _fs_files(tree, root_node=None) -> dict[str, object]:
    """Map rel path (no leading slash) to file node for nodes that belong to a filesystem tree."""
    out = {}
    for n in tree.nodes:
        if n.kind == "file" and n.rel is not None:
            out[n.rel.lstrip("/")] = n
    return out


def _read(tree, node) -> bytes:
    return tree.blob_path(node).read_bytes()


def _assert_standard_tree(tree, expect_symlink: bool = True) -> None:
    files = _fs_files(tree)
    assert "etc/hostname" in files, sorted(files)
    assert _read(tree, files["etc/hostname"]) == HOSTNAME
    assert _read(tree, files["lib/blob.bin"]) == (TREE / "lib" / "blob.bin").read_bytes()
    assert _read(tree, files[LONG_NAME]) == LONG_CONTENT
    if expect_symlink:
        links = [n for n in tree.nodes if n.kind == "symlink" and n.rel == "/lib/link_to_hostname"]
        assert links and links[0].link_target == "../etc/hostname"


# ----------------------------------------------------------------------------- positive
@pytest.mark.parametrize("name", ["jffs2_le.img", "jffs2_be.img"])
def test_jffs2_both_endians(tmp_path, name):
    tree = _scan(tmp_path, _image(tmp_path, name))
    root = tree.nodes[0]
    assert root.fmt == "jffs2"
    assert root.meta.get("is_root") is True
    _assert_standard_tree(tree)


def test_ubi_volume_is_emitted_and_holds_ubifs(tmp_path):
    tree = _scan(tmp_path, _image(tmp_path, "ubi.img"))
    vols = [n for n in tree.nodes if n.path.endswith(".ubivol")]
    assert len(vols) == 1, [n.path for n in tree.nodes]
    assert vols[0].fmt == "ubifs"
    assert vols[0].meta.get("is_root") is True or any(c.rel for c in tree.kids(vols[0].id))
    _assert_standard_tree(tree)


def test_raw_ubifs(tmp_path):
    tree = _scan(tmp_path, _image(tmp_path, "ubifs.img"))
    assert tree.nodes[0].fmt == "ubifs"
    _assert_standard_tree(tree)


def test_ubifs_damaged_master_length_does_not_allocate_it(tmp_path):
    """ubi_reader reads the master node's claimed length (len - 8) in one read: a damaged 32-bit length
    made Python allocate up to 4 GiB for a 195 KB image. Reads are clipped to the image."""
    import tracemalloc
    data = bytearray(_image(tmp_path, "ubifs.img").read_bytes())
    leb = 15360  # mkfs.ubifs -e 15360: the master node starts LEB 1
    assert data[leb:leb + 4] == fs_b.UBIFS_MAGIC
    struct.pack_into("<I", data, leb + 16, 0xFFFFFFF0)
    img = tmp_path / "acme-ubifs.img"
    img.write_bytes(bytes(data))
    tracemalloc.start()
    try:
        Extractor(tmp_path / "work", isolate=False).scan(img)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < (256 << 20), peak >> 20


@pytest.mark.parametrize("name", ["fat12.img.gz", "fat16.img.gz", "fat32.img.gz"])
def test_fat_variants_with_lfn(tmp_path, name):
    tree = _scan(tmp_path, _image(tmp_path, name))
    root = tree.nodes[0]
    assert root.fmt == "fat"
    expected_kind = {"fat12.img.gz": "FAT12", "fat16.img.gz": "FAT16", "fat32.img.gz": "FAT32"}[name]
    assert root.meta["format_info"]["fat_type"] == expected_kind
    files = _fs_files(tree)
    assert LONG_NAME in files
    assert _read(tree, files[LONG_NAME]) == LONG_CONTENT
    assert _read(tree, files["etc/hostname"]) == HOSTNAME
    assert _read(tree, files["lib/blob.bin"]) == (TREE / "lib" / "blob.bin").read_bytes()


def test_iso9660_with_rock_ridge_symlink(tmp_path):
    tree = _scan(tmp_path, _image(tmp_path, "iso9660.img.gz"))
    assert tree.nodes[0].fmt == "iso9660"
    assert tree.nodes[0].meta["format_info"]["iso_namespace"] == "rock ridge"
    _assert_standard_tree(tree)


# ----------------------------------------------------------------------- yaffs2 writer
def make_yaffs(page: int = 2048, spare: int = 64, big_endian: bool = False, extra: bool = False, toff: int = 0,
               file_first: bool = False) -> bytes:
    """A tiny yaffs2-layout image: chunk = page bytes of data + spare bytes of tags (seq, obj, chunk, n_bytes)."""
    e = ">" if big_endian else "<"
    stride = page + spare
    chunks: list[tuple[bytes, int, int, int]] = []  # (page bytes, obj_id, chunk_id, n_bytes)

    def header(otype: int, parent: int, name: bytes, mode: int, size: int = 0, alias: bytes = b"",
               equiv: int = 0) -> bytes:
        # struct yaffs_obj_hdr as yaffs_guts.h lays it out (name[256] ends at 266; yst_mode is 4-aligned at 268)
        b = bytearray(b"\xff" * page)
        struct.pack_into(e + "IIH", b, 0, otype, parent, 0xFFFF)
        b[10:10 + len(name)] = name
        b[10 + len(name)] = 0
        struct.pack_into(e + "I", b, 268, mode)
        struct.pack_into(e + "I", b, 292, size)
        struct.pack_into(e + "I", b, 296, equiv)
        b[300:300 + len(alias)] = alias
        b[300 + len(alias)] = 0
        return bytes(b)

    def data(content: bytes) -> bytes:
        return content + b"\xff" * (page - len(content))

    if file_first:  # mkyaffs2image writes no root header; the first object may be a file in the root
        chunks.append((header(1, 1, b"first.txt", 0o100644, 3), 6, 0, 0))
        chunks.append((data(b"one"), 6, 1, 3))
    chunks.append((header(3, 1, b"", 0o40755), 1, 0, 0))  # root directory, obj 1
    chunks.append((header(3, 1, b"etc", 0o40755), 2, 0, 0))
    chunks.append((header(1, 1, b"hello.txt", 0o100644, 17), 3, 0, 0))
    chunks.append((data(b"hello from yaffs\n"), 3, 1, 17))
    chunks.append((header(1, 2, b"inner.txt", 0o100644, 5), 4, 0, 0))
    chunks.append((data(b"inner"), 4, 1, 5))
    chunks.append((header(2, 1, b"link", 0o120777, 0, b"etc/inner.txt"), 5, 0, 0))
    chunks.append((header(4, 1, b"hard.txt", 0o100644, 0, equiv=3), 7, 0, 0))
    out = bytearray()
    for seq, (pg, obj, cid, n) in enumerate(chunks, start=1):
        out += pg
        if extra and cid == 0:  # packed tags2 with extra header info: flag + parent in chunk_id, type in obj_id
            otype, parent = struct.unpack_from(e + "II", pg, 0)
            tags = struct.pack(e + "IIII", seq, obj | (otype << 28), 0x80000000 | parent, n)
        else:
            tags = struct.pack(e + "IIII", seq, obj, cid, n)
        oob = b"\xff" * toff + tags
        out += oob + b"\xff" * (spare - len(oob))
    return bytes(out)


@pytest.mark.parametrize("page,spare,big,extra,toff,file_first", [
    (2048, 64, False, False, 0, False), (2048, 64, True, False, 0, False), (4096, 128, False, False, 0, False),
    (2048, 64, False, True, 0, True), (2048, 64, True, True, 2, False), (512, 16, False, False, 0, False)])
def test_yaffs2_generated_image(tmp_path, page, spare, big, extra, toff, file_first):
    img = tmp_path / "yaffs.img"
    img.write_bytes(make_yaffs(page, spare, big, extra=extra, toff=toff, file_first=file_first))
    tree = _scan(tmp_path, img)
    files = _fs_files(tree)
    assert "hello.txt" in files, [n.path for n in tree.nodes]
    assert _read(tree, files["hello.txt"]) == b"hello from yaffs\n"
    assert _read(tree, files["etc/inner.txt"]) == b"inner"
    links = [n for n in tree.nodes if n.kind == "symlink"]
    assert links and links[0].link_target == "etc/inner.txt"
    assert _read(tree, files["hard.txt"]) == b"hello from yaffs\n"
    if file_first:
        assert _read(tree, files["first.txt"]) == b"one"


def test_yaffs2_is_not_carvable():
    h = [x for x in fs_b.HANDLERS if x.name == "yaffs2"][0]
    assert h.carvable is False
    assert h.is_filesystem is True


# ------------------------------------------------------------------------- probes
def test_jffs2_probe_rejects_random_data_with_magic():
    rng = random.Random(1)
    data = bytearray(rng.randbytes(200_000))
    for i in range(0, len(data) - 2, 4096):
        data[i:i + 2] = b"\x85\x19"
    h = fs_b.Jffs2()
    assert h.probe(BytesIO(bytes(data)), 0, len(data)) is None
    assert h.probe(BytesIO(bytes(data)), 4096, len(data)) is None


def test_jffs2_probe_accepts_real_image(tmp_path):
    img = _image(tmp_path, "jffs2_le.img")
    h = fs_b.Jffs2()
    with open(img, "rb") as f:
        size = img.stat().st_size
        m = h.probe(f, 0, size)
    assert m is not None and m.length is None


def test_fat_probe_rejects_bogus_boot_sector():
    bs = bytearray(512)
    bs[11:13] = struct.pack("<H", 512)
    bs[13] = 1
    bs[14:16] = struct.pack("<H", 1)
    bs[16] = 2
    bs[21] = 0xF8
    bs[22:24] = struct.pack("<H", 0)  # no FAT size: invalid
    bs[510:512] = b"\x55\xaa"
    assert fs_b._fat_bpb(bytes(bs)) is None


def test_yaffs_layout_rejects_random_data():
    rng = random.Random(2)
    data = b"\x03\x00\x00\x00\x01\x00\x00\x00\xff\xff" + rng.randbytes(100_000)
    assert fs_b._y_layout(BytesIO(data), 0, len(data)) is None


# ------------------------------------------------------------------------- hostile
def _hostile_scan(tmp_path: Path, data: bytes, name: str = "hostile.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    t0 = time.monotonic()
    tree = _scan(tmp_path, p)  # must not raise
    elapsed = time.monotonic() - t0
    assert elapsed < SCAN_BUDGET_S, f"{name} took {elapsed:.1f}s"
    assert tree.nodes and tree.nodes[0].kind == "file"
    return tree


def test_truncated_jffs2(tmp_path):
    data = (FIX / "jffs2_le.img").read_bytes()
    _hostile_scan(tmp_path, data[:3000])


def test_truncated_fat12(tmp_path):
    data = gzip.decompress((FIX / "fat12.img.gz").read_bytes())
    _hostile_scan(tmp_path, data[:100_000])


def test_truncated_ubi(tmp_path):
    data = (FIX / "ubi.img").read_bytes()
    _hostile_scan(tmp_path, data[:70_000])


def test_truncated_iso(tmp_path):
    data = gzip.decompress((FIX / "iso9660.img.gz").read_bytes())
    _hostile_scan(tmp_path, data[:0x9000])


def test_corrupted_fat_boot_sector_fields(tmp_path):
    data = bytearray(gzip.decompress((FIX / "fat12.img.gz").read_bytes()))
    data[11:13] = b"\x03\x03"  # bytes per sector 771: invalid
    _hostile_scan(tmp_path, bytes(data))


def test_corrupted_jffs2_header_crc(tmp_path):
    data = bytearray((FIX / "jffs2_le.img").read_bytes())
    data[8:12] = b"\xde\xad\xbe\xef"  # first node header CRC
    _hostile_scan(tmp_path, bytes(data))


def test_corrupted_ubi_headers(tmp_path):
    data = bytearray((FIX / "ubi.img").read_bytes())
    data[16:20] = struct.pack(">I", 0x7FFFFFFF)  # absurd vid header offset in EC header 0
    data[20:24] = struct.pack(">I", 0x7FFFFFFF)
    _hostile_scan(tmp_path, bytes(data))


def test_corrupted_iso_block_count(tmp_path):
    data = bytearray(gzip.decompress((FIX / "iso9660.img.gz").read_bytes()))
    data[0x8000 + 80:0x8000 + 84] = struct.pack("<I", 0xFFFFFFFF)
    data[0x8000 + 84:0x8000 + 88] = struct.pack(">I", 0xFFFFFFFF)
    _hostile_scan(tmp_path, bytes(data))


@pytest.mark.parametrize("prefix", [
    b"\x85\x19" * 4 + b"\x00" * 8,
    b"UBI#",
    b"\x31\x18\x10\x06",
    b"\x03\x00\x00\x00\x01\x00\x00\x00\xff\xff",
    b"\x00\x00\x00\x03\x00\x00\x00\x01\xff\xff",
])
def test_random_bytes_with_magic_prefix(tmp_path, prefix):
    rng = random.Random(7)
    data = prefix + rng.randbytes(300_000)
    _hostile_scan(tmp_path, data)


def test_random_bytes_with_fat_iso_magics(tmp_path):
    rng = random.Random(9)
    data = bytearray(rng.randbytes(200_000))
    data[54:59] = b"FAT12"
    data[510:512] = b"\x55\xaa"
    data[0x8001:0x8006] = b"CD001"
    data[82:87] = b"FAT32"
    _hostile_scan(tmp_path, bytes(data))


def test_pure_random_data_yields_no_filesystem(tmp_path):
    rng = random.Random(11)
    tree = _hostile_scan(tmp_path, rng.randbytes(100_000))
    assert not any(n.rel for n in tree.nodes)
