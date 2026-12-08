"""Tests for the pure-Python SquashFS 2.x/3.x and big-endian 4.0 reader (squashfs_legacy.py).

The fixtures in tests/fixtures/squashfs_legacy/ are written by real mksquashfs (2.2-r2, 3.4 and 4.6.1), except
the big-endian 4.0 images (sq40-be-*): 4.6.1 cannot write big-endian v4, so those are its little-endian output
with metadata byte-swapped by build/swap_v4.py. MANIFEST.json marks them. Truth (each path, kind, mode, size,
SHA-256 and symlink target) comes from the input tree inside the build container, before mksquashfs ran.

The hostile-input cases are built inline (a few hundred bytes each) because they need inconsistent
structures no real tool writes.
"""

from __future__ import annotations

import json
import stat
import struct
import time
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "squashfs_legacy"
MANIFEST_PATH = FIX / "MANIFEST.json"
MANIFEST = json.loads(MANIFEST_PATH.read_text()) if MANIFEST_PATH.exists() else {"fixtures": {}}
HOSTILE_BUDGET_S = 5.0
KIND = {"file": "file", "dir": "dir", "symlink": "symlink", "other": "other"}
# fixtures whose compressor the reader does not implement (none are built: lzo is refused by the reader, see
# test_lzo_is_unsupported_not_a_crash)
UNSUPPORTED: set[str] = set()


def _scan(tmp_path: Path, path: Path):
    return Extractor(tmp_path / f"w-{path.name}").scan(path)


def _fs_nodes(tree) -> dict[str, object]:
    return {n.rel.lstrip("/"): n for n in tree.nodes if n.root is not None and n.rel is not None}


def _fixture_names() -> list[str]:
    return sorted(MANIFEST["fixtures"])


@pytest.mark.skipif(not _fixture_names(), reason="no squashfs_legacy fixtures built yet")
@pytest.mark.parametrize("name", _fixture_names())
def test_fixture_matches_truth(tmp_path, name):
    rec = MANIFEST["fixtures"][name]
    path = FIX / name
    assert path.exists(), name
    if name in UNSUPPORTED:
        tree = _scan(tmp_path, path)
        assert not _fs_nodes(tree), "unsupported compressor must not produce entries"
        return
    tree = _scan(tmp_path, path)
    assert tree.nodes[0].fmt == "squashfs", tree.nodes[0].fmt
    nodes = _fs_nodes(tree)
    truth = {e["path"]: e for e in rec["entries"]}
    assert set(nodes) == set(truth), (sorted(set(nodes) ^ set(truth)))
    for rel, want in truth.items():
        got = nodes[rel]
        assert got.kind == KIND[want["kind"]], (rel, got.kind)
        assert stat.S_IMODE(got.mode or 0) == int(want["mode"], 8), (rel, oct(got.mode or 0), want["mode"])
        if want["kind"] == "file":
            assert got.size == want["size"], rel
            assert got.sha256 == want["sha256"], rel
            assert tree.blob_path(got).read_bytes() is not None
        if want["kind"] == "symlink":
            assert got.link_target == want["target"], rel


@pytest.mark.skipif(not _fixture_names(), reason="no squashfs_legacy fixtures built yet")
@pytest.mark.parametrize("name", [n for n in _fixture_names() if n not in UNSUPPORTED])
def test_pure_reader_matches_truth_on_every_fixture(tmp_path, name):
    """Drives squashfs_legacy.read_image directly, so little-endian v4 (normally the library's) is covered too."""
    from firmbom.extract.base import BlobStore, ExtractContext, Limits
    from firmbom.extract.handlers import squashfs_legacy as sl
    rec = MANIFEST["fixtures"][name]
    store = BlobStore(tmp_path / "blobs")
    ctx = ExtractContext(store, Limits(), tmp_path / "w")
    sl.read_image(FIX / name, 0, None, ctx)
    got = {rel: e for rel, e in ctx.entries.items()}
    truth = {e["path"]: e for e in rec["entries"]}
    assert set(got) == set(truth), sorted(set(got) ^ set(truth))
    for rel, want in truth.items():
        e = got[rel]
        assert e.kind == KIND[want["kind"]], rel
        assert stat.S_IMODE(e.mode or 0) == int(want["mode"], 8), rel
        if want["kind"] == "file":
            assert e.size == want["size"], rel
            assert e.sha256 == want["sha256"], rel  # the blob store is content-addressed by SHA-256
        if want["kind"] == "symlink":
            assert e.target == want["target"], rel
    assert not ctx.warnings, ctx.warnings[:3]


@pytest.mark.skipif(not _fixture_names(), reason="no squashfs_legacy fixtures built yet")
def test_fixtures_cover_each_layout():
    """Guards the matrix: the reader is only tested against what the manifest actually contains."""
    sup = {(r["superblock"]["major"], r["superblock"]["endian"]) for r in MANIFEST["fixtures"].values()}
    assert {(2, "little"), (3, "little"), (3, "big"), (2, "big"), (4, "big")} <= sup, sup


# ----------------------------------------------------------------------------- hostile inputs

def _rel_bytes(path: Path) -> bytes:
    return path.read_bytes()


def _mini_v3(inode_table: bytes, dir_table: bytes, root_off: int = 0) -> bytes:
    """A tiny little-endian v3 image: superblock, one uncompressed inode block and one directory block.

    Uncompressed metadata blocks carry bit 15 in their 2-byte header (size | 0x8000).
    """
    sb_len = 119
    inode_at = 128
    dir_at = inode_at + 2 + len(inode_table)
    end = dir_at + 2 + len(dir_table)
    sb = bytearray(128)
    struct.pack_into("<I", sb, 0, 0x73717368)  # hsqs
    struct.pack_into("<I", sb, 4, 2)  # inodes
    struct.pack_into("<HH", sb, 28, 3, 1)  # 3.1
    struct.pack_into("<H", sb, 34, 17)  # block_log
    struct.pack_into("<I", sb, 51, 131072)  # block_size
    struct.pack_into("<I", sb, 55, 0)  # fragments
    struct.pack_into("<Q", sb, 43, (0 << 16) | root_off)  # root inode
    struct.pack_into("<Q", sb, 63, end)  # bytes_used
    struct.pack_into("<Q", sb, 87, inode_at)  # inode_table_start
    struct.pack_into("<Q", sb, 95, dir_at)  # directory_table_start
    struct.pack_into("<Q", sb, 103, end)  # fragment_table_start (no fragments)
    assert sb_len <= 128
    body = bytearray(sb)
    body += struct.pack("<H", 0x8000 | len(inode_table)) + inode_table
    body += struct.pack("<H", 0x8000 | len(dir_table)) + dir_table
    return bytes(body)


def _v3_base(typ: int, perms: int = 0o755, mtime: int = 1700000000) -> bytes:
    word = (typ & 0xF) | ((perms & 0xFFF) << 4)
    return struct.pack("<IIi", word, mtime, 1)


def _v3_dir_inode(size: int, block: int, off: int) -> bytes:
    raw = _v3_base(1)
    raw += struct.pack("<I", 2)  # nlink
    raw += struct.pack("<I", (size & 0x7FFFF) | ((off & 0x1FFF) << 19))
    raw += struct.pack("<I", block)  # start_block
    raw += struct.pack("<I", 0)  # parent_inode
    return raw  # 28 bytes


def _v3_dir_listing(entries: list[tuple[str, int, int, int]]) -> bytes:
    """entries: (name, inode offset, type, inode block offset in the inode table) in one header block."""
    out = bytearray(struct.pack("<BII", len(entries) - 1, 0, 1))
    for name, eoff, typ, _blk in entries:
        nb = name.encode()
        word = (eoff & 0x1FFF) | ((typ & 7) << 13) | ((len(nb) - 1) << 16)
        out += struct.pack("<I", word)[:4] + b"\0"  # 5-byte entry header: 40 bits
        out += nb
    return bytes(out)


def _run(tmp_path: Path, name: str, data: bytes):
    p = tmp_path / name
    p.write_bytes(data)
    t0 = time.monotonic()
    tree = _scan(tmp_path, p)
    assert time.monotonic() - t0 < HOSTILE_BUDGET_S
    return tree


# ----------------------------------------------------------------------------- block codecs

def _codec_reader():
    """A reader with only the codec chain set up (no image): decodes single blocks."""
    from firmbom.extract.handlers import squashfs_legacy as sl
    sb = sl.Super(major=3, minor=1, be=False, inodes=1, block_size=131072, block_log=17, fragments=0,
                  flags=0, root_block=0, root_off=0, bytes_used=0, inode_table=0, dir_table=0, frag_table=0)
    return sl._Reader(None, 0, 0, sb)


@pytest.mark.parametrize("kind", ["zlib", "lzma-alone", "lzma-raw"])
def test_block_codec_chain_decodes_each_v3_codec(kind):
    """Each compressor's output, made by the real library (zlib, liblzma), must decode through the chain."""
    import lzma
    import zlib
    from firmbom.extract.handlers import squashfs_legacy as sl
    data = (b"squashfs block payload " * 4000)[:65536]
    if kind == "zlib":
        payload = zlib.compress(data)
    elif kind == "lzma-alone":
        payload = lzma.compress(data, format=lzma.FORMAT_ALONE)
    else:
        payload = lzma.compress(data, format=lzma.FORMAT_RAW, filters=sl._RAW_FILTERS)
    rd = _codec_reader()
    out = rd._decode(payload, 131072, len(data))
    assert out == data
    # a second block of the same kind is decoded first with the codec that worked last time
    assert rd._decode(payload, 131072, len(data)) == data
    assert rd.order[0] == kind or kind == "zlib"


@pytest.mark.parametrize("layout", ["alone13", "hdr5"])
def test_squashfs4_lzma_id2_blocks_in_both_layouts(layout):
    """Compression id 2 (squashfs-lzma, 4.0 images on OpenWrt-era routers): a 13-byte header (LZMA-alone
    properties, dictionary, uncompressed size) or a 5-byte header (properties, dictionary) before a raw LZMA1
    stream. Both are made here with liblzma; the reader takes either."""
    import lzma
    from firmbom.extract.handlers import squashfs_legacy as sl
    data = (b"Acme metadata record " * 500)[:8192]
    props, dic = 0x6D, 1 << 24  # lc=1, lp=2, pb=2 as on the CPE510 image; a 16 MiB dictionary
    filt = [{"id": lzma.FILTER_LZMA1, "lc": 1, "lp": 2, "pb": 2, "dict_size": dic}]
    raw = lzma.compress(data, format=lzma.FORMAT_RAW, filters=filt)
    if layout == "alone13":
        payload = struct.pack("<BIQ", props, dic, len(data)) + raw
    else:
        payload = struct.pack("<BI", props, dic) + raw
    fn = sl._v4_codec(2)
    assert fn(payload, 131072, None) == data
    assert fn(payload, 131072, len(data)) == data
    rd = sl._Reader(None, 0, 0, sl.Super(major=4, minor=0, be=False, inodes=1, block_size=131072, block_log=17,
                                         fragments=0, flags=0, root_block=0, root_off=0, bytes_used=0,
                                         inode_table=0, dir_table=0, frag_table=0, compression=2))
    assert rd._decode(payload, 131072, None) == data


def test_lzo_is_unsupported_not_a_crash():
    """lzo has no decoder here: the reader refuses with Unsupported before it adds any entry."""
    from firmbom.extract.handlers import squashfs_legacy as sl
    with pytest.raises(sl.Unsupported):
        sl._v4_codec(3)


def test_block_codec_chain_rejects_truncation():
    import lzma
    import zlib
    from firmbom.extract.handlers import squashfs_legacy as sl
    data = bytes(range(256)) * 40
    rd = _codec_reader()
    # zlib and LZMA-alone carry their end; a cut stream is refused
    for payload in (zlib.compress(data)[:-8], lzma.compress(data, format=lzma.FORMAT_ALONE)[:-8]):
        with pytest.raises(sl._Bad):
            rd._decode(payload, 131072, len(data))
    # raw LZMA with a known block length: a cut stream yields too little output
    raw = lzma.compress(data, format=lzma.FORMAT_RAW, filters=sl._RAW_FILTERS)
    with pytest.raises(sl._Bad):
        sl._lzma_raw_decode(raw[: len(raw) // 2], 131072, len(data))


def test_hostile_truncated_image_does_not_raise(tmp_path):
    for name in ("sq31-le-zlib.sqsh", "sq40-be-gzip.sqsh", "sq21-be-zlib.sqsh"):
        if not (FIX / name).exists():
            continue
        data = _rel_bytes(FIX / name)
        _run(tmp_path, f"trunc-{name}", data[: len(data) // 2])


@pytest.mark.parametrize("name", ["sq31-le-zlib.sqsh", "sq40-be-gzip.sqsh"])
def test_hostile_offset_past_end(tmp_path, name):
    if not (FIX / name).exists():
        pytest.skip("fixture not built")
    data = bytearray(_rel_bytes(FIX / name))
    if data[:4] == b"hsqs":
        struct.pack_into("<Q", data, 87, 0xFFFF_FFFF_FFF0)  # v3 inode_table_start
    else:
        struct.pack_into(">Q", data, 64, 0xFFFF_FFFF_FFF0)  # v4 inode_table_start
    _run(tmp_path, f"offset-{name}", bytes(data))


def test_hostile_directory_loop(tmp_path):
    # root -> "a" -> the root inode itself: the loop is cut by inode position, nothing is added
    root = _v3_dir_inode(size=3 + 9 + 5 + 1, block=0, off=0)
    listing = _v3_dir_listing([("a", 0, 1, 0)])
    # file_size counts the listing plus 3 bytes
    root = _v3_dir_inode(size=len(listing) + 3, block=0, off=0)
    tree = _run(tmp_path, "loop.sqsh", _mini_v3(root, listing))
    assert not _fs_nodes(tree)


def test_hostile_huge_claimed_size_and_count(tmp_path):
    root = _v3_dir_inode(size=0, block=0, off=0)
    # LREG (type 9) claiming 2^62 bytes: its block list would be far larger than the metadata bound
    lreg = _v3_base(9) + struct.pack("<I", 1) + struct.pack("<Q", 0) + struct.pack("<I", 0xFFFFFFFF) \
        + struct.pack("<I", 0) + struct.pack("<Q", 1 << 62)
    # REG (type 2) claiming 4 GiB-1 with a block list that points outside the image
    reg = _v3_base(2) + struct.pack("<I", 1) + struct.pack("<Q", 1 << 40) + struct.pack("<I", 0xFFFFFFFF) \
        + struct.pack("<I", 0) + struct.pack("<I", 0xFFFFFFFF)
    inode_table = root + lreg + reg
    listing = _v3_dir_listing([("huge", len(root), 9, 0), ("reg", len(root) + len(lreg), 2, 0)])
    root = _v3_dir_inode(size=len(listing) + 3, block=0, off=0)
    inode_table = root + lreg + reg
    tree = _run(tmp_path, "huge.sqsh", _mini_v3(inode_table, listing))
    nodes = _fs_nodes(tree)
    assert "huge" not in nodes or nodes["huge"].kind != "file"
    assert "reg" not in nodes or nodes["reg"].kind != "file" or nodes["reg"].size < (1 << 32)


def _swap_meta_headers(img: bytearray) -> int:
    """Rewrite every metadata block header of a big-endian 4.0 image as little-endian (the layout some vendor
    tools write); returns how many headers were swapped. Block starts come from the superblock and the
    fragment, export and id indexes; each chain of blocks is walked until it reaches an index."""
    sb = bytes(img[:96])
    q = lambda off: struct.unpack_from(">Q", sb, off)[0]  # noqa: E731
    inodes, frags = struct.unpack_from(">I", sb, 4)[0], struct.unpack_from(">I", sb, 16)[0]
    no_ids = struct.unpack_from(">H", sb, 26)[0]
    id_idx, inode_t, dir_t, frag_idx, export_idx = q(48), q(64), q(72), q(80), q(88)
    stops, starts = set(), {inode_t, dir_t}
    for idx, n in ((frag_idx, -(-frags // 512)), (export_idx, -(-inodes // 1024)), (id_idx, -(-no_ids // 2048))):
        if idx != 0xFFFFFFFFFFFFFFFF and n:
            stops.add(idx)
            starts.update(struct.unpack_from(">Q", img, idx + 8 * i)[0] for i in range(n))
    done = set()
    for pos in sorted(starts):
        while pos not in done and pos not in stops and pos < q(40):
            done.add(pos)
            (c,) = struct.unpack_from(">H", img, pos)
            struct.pack_into("<H", img, pos, c)
            pos += 2 + (c & 0x7FFF)
    return len(done)


def test_table_pointers_short_by_a_constant(tmp_path):
    """Some big-endian 4.0 images record every table pointer (inode, directory, fragment index, and the block
    pointers inside the index tables) 0x1000 bytes short: the tables sit after a 4 KiB gap the superblock does not
    count. The fixture is changed the same way (a gap of junk before the inode table, pointers left as they were);
    the reader must find the shift from the first inode block and read the same files."""
    from firmbom.extract.base import BlobStore, ExtractContext, Limits
    from firmbom.extract.handlers import squashfs_legacy as sl
    name = "sq40-be-xz.sqsh"
    if name not in MANIFEST["fixtures"]:
        pytest.skip("fixture not built")
    img = (FIX / name).read_bytes()
    inode_t = struct.unpack_from(">Q", img, 64)[0]
    shifted = img[:inode_t] + b"\xaa" * 0x1000 + img[inode_t:]
    p = tmp_path / "acme-shifted.sqsh"
    p.write_bytes(shifted)
    ctx = ExtractContext(BlobStore(tmp_path / "blobs"), Limits(), tmp_path / "w")
    sl.read_image(p, 0, None, ctx)
    truth = {e["path"]: e for e in MANIFEST["fixtures"][name]["entries"]}
    assert set(ctx.entries) == set(truth)
    assert all(ctx.entries[r].sha256 == t["sha256"] for r, t in truth.items() if t["kind"] == "file")


def test_table_shift_search_reads_a_bounded_number_of_headers(tmp_path, monkeypatch):
    """The shift search walks a block chain per candidate shift. A 3 MiB inode-table region of 3-byte blocks (a
    1-byte stored block, over and over) whose first header is invalid makes every walk long: ~680 aligned shifts x
    1M headers without a bound. The search stops after SHIFT_SEARCH_HEADERS headers in all."""
    from firmbom.extract.base import BlobStore, ExtractContext, Limits
    from firmbom.extract.handlers import squashfs_legacy as sl
    name = "sq40-be-xz.sqsh"
    if name not in MANIFEST["fixtures"]:
        pytest.skip("fixture not built")
    x, span = 0x100, 3 << 20
    body = bytearray(x + span + 0x200)
    body[:96] = (FIX / name).read_bytes()[:96]  # a real big-endian xz superblock, its tables moved
    body[x:x + 2] = b"\x00\x00"  # the first inode block has size 0: the shift search runs
    body[x + 2:x + span] = (b"\x80\x01\x00" * (span // 3 + 1))[:span - 2]
    struct.pack_into(">Q", body, 40, len(body))  # bytes_used
    struct.pack_into(">Q", body, 64, x)  # inode table
    struct.pack_into(">Q", body, 72, x + span)  # directory table
    p = tmp_path / "acme-tiny-chain.sqsh"
    p.write_bytes(bytes(body))
    reads = {"n": 0}
    real = sl._Reader._read

    def counting(self, pos, n):
        reads["n"] += 1
        return real(self, pos, n)

    monkeypatch.setattr(sl, "SHIFT_SEARCH_HEADERS", 2000)
    monkeypatch.setattr(sl._Reader, "_read", counting)
    ctx = ExtractContext(BlobStore(tmp_path / "blobs"), Limits(), tmp_path / "w")
    with pytest.raises(sl._Bad):  # no shift fits: the tables do not read, a data error and not a hang
        sl.read_image(p, 0, None, ctx)
    assert reads["n"] < 2000 + 500, reads


def test_big_endian_image_with_little_endian_metadata_headers(tmp_path):
    """Some vendor builds of a big-endian 4.0 image keep the 16-bit metadata block headers little-endian; the
    header order is the one whose block chain lands exactly on the directory table (a decoder cannot tell: it
    stops at its stream end and ignores the next block's bytes)."""
    from firmbom.extract.base import BlobStore, ExtractContext, Limits
    from firmbom.extract.handlers import squashfs_legacy as sl
    name = "sq40-be-xz.sqsh"
    if name not in MANIFEST["fixtures"]:
        pytest.skip("fixture not built")
    img = bytearray((FIX / name).read_bytes())
    assert _swap_meta_headers(img) > 3
    p = tmp_path / "acme-vendor.sqsh"
    p.write_bytes(bytes(img))
    ctx = ExtractContext(BlobStore(tmp_path / "blobs"), Limits(), tmp_path / "w")
    sl.read_image(p, 0, None, ctx)
    truth = {e["path"]: e for e in MANIFEST["fixtures"][name]["entries"]}
    assert set(ctx.entries) == set(truth)
    assert all(ctx.entries[r].sha256 == t["sha256"] for r, t in truth.items() if t["kind"] == "file")
    assert not ctx.warnings, ctx.warnings[:3]
