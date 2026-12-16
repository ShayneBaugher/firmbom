"""XFS: reference images made by mkfs.xfs (xfsprogs 6.6; v5 populated by a loop mount, v4 by ``mkfs.xfs -p`` because
the test kernel cannot mount v4), packed sparse; every entry is compared with a manifest taken from the source tree.
Plus hostile variants. The same images, scanned through the whole engine, were also checked against the manifests
when the fixtures were made (see tests/fixtures/fs2/README.md)."""

from __future__ import annotations

import random
import stat
import struct

from firmbom.extract.handlers import fs_xfs
from firmbom.extract.handlers.fs_util import crc32c
from test_fs_sparse import SparseImage, compare, direct, load, manifest


def run(tmp_path, monkeypatch, img):
    return direct(tmp_path, fs_xfs.Xfs(), img, monkeypatch, fs_xfs)


def test_xfs_v5_matches_the_source_tree(tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, load("xfs-fx5"))
    want = manifest("xfs-fx5")
    assert len(want) > 500 and compare(got, want) == []
    assert ctx.meta.get("xfs_version") == 5 and not ctx.warnings


def test_xfs_v4_matches_the_source_tree(tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, load("xfs-fx4"))
    assert compare(got, manifest("xfs-fx4")) == []
    assert ctx.meta.get("xfs_version") == 4 and not ctx.warnings


def test_xfs_crc32c_known_vector():
    assert crc32c(b"123456789") == 0xE3069283


def test_xfs_inode_formats_covered():
    """The fixtures must exercise btree extents, remote symlinks, block / data directories and device inodes."""
    seen = set()
    for name in ("xfs-fx5", "xfs-fx4"):
        img = load(name)
        fs = fs_xfs._Xfs(img, 0, img.size)
        stack = [fs.inode(fs.rootino)]
        while stack:
            i = stack.pop()
            kind = stat.S_IFMT(i["mode"])
            seen.add((kind, i["fmt"]))
            if kind == stat.S_IFDIR:
                stack += [fs.inode(n) for nm, n in fs.entries(i) if nm not in (b".", b"..")]
    assert (stat.S_IFREG, 3) in seen and (stat.S_IFLNK, 2) in seen and (stat.S_IFDIR, 1) in seen
    assert (stat.S_IFDIR, 2) in seen and (stat.S_IFCHR, 0) in seen


def test_xfs_truncated_image_is_reported_not_silent(tmp_path, monkeypatch):
    cut = load("xfs-fx5").copy(3 << 20)
    ctx, got = run(tmp_path, monkeypatch, cut)
    assert ctx.warnings or got  # opened with warnings, never silent
    assert any("shorter" in w for w in ctx.warnings)


def test_xfs_bad_superblock_crc_warns_but_reads(tmp_path, monkeypatch):
    img = load("xfs-fx5")
    img.patch(108, b"Z")  # label byte: breaks the CRC only
    ctx, got = run(tmp_path, monkeypatch, img)
    assert any("CRC" in w for w in ctx.warnings) and got["README.txt"][0] == "file"


def test_xfs_random_and_other_data_are_not_xfs():
    rnd = random.Random(5)
    for data in (bytes(rnd.getrandbits(8) for _ in range(20000)), b"XFSB" + bytes(20000)):
        img = SparseImage(len(data))
        img.patch(0, data)
        assert fs_xfs.Xfs().probe(img, 0, len(data)) is None


def test_xfs_secondary_superblock_is_not_a_filesystem():
    img = load("xfs-fx4")
    fs = fs_xfs._Xfs(img, 0, img.size)
    assert fs.agcount > 1
    assert fs_xfs.Xfs().probe(img, fs.agblocks * fs.bs, img.size) is None


def _patch_inode(img, name, patch):
    fs = fs_xfs._Xfs(img, 0, img.size)
    ino = fs.inode(fs.rootino)
    for part in name.split("/"):
        ino = next(fs.inode(n) for nm, n in fs.entries(ino) if nm == part.encode())
    pos = fs.inode_pos(ino["ino"])
    img.seek(pos)
    raw = bytearray(img.read(fs.sb["inodesize"]))
    patch(raw, fs)
    img.patch(pos, bytes(raw))


def test_xfs_absurd_file_size_is_reported_not_extracted(tmp_path, monkeypatch):
    img = load("xfs-fx4")
    _patch_inode(img, "README.txt", lambda raw, fs: raw.__setitem__(slice(56, 64), struct.pack(">q", 1 << 50)))
    ctx, got = run(tmp_path, monkeypatch, img)
    assert got["README.txt"][0] == "other" and got["etc/acme.conf"][0] == "file"
    assert any("README.txt" in w for w in ctx.warnings)


def test_xfs_extent_past_the_end_and_directory_loop(tmp_path, monkeypatch):
    img = load("xfs-fx4")

    def far(raw, fs):  # first extent of a regular file: start block far beyond the file system
        rec = int.from_bytes(raw[100:116], "big")
        rec = (rec & ~(((1 << 52) - 1) << 21)) | (((1 << 40) - 1) << 21)
        raw[100:116] = rec.to_bytes(16, "big")
    _patch_inode(img, "bin/acme-tool", far)

    def loop(raw, fs):  # the short-form directory "d" now names the root as its only child
        nl = raw[100 + 6]
        pos = 100 + 6 + 3 + nl + 1
        raw[pos:pos + 4] = struct.pack(">I", fs.rootino & 0xFFFFFFFF)
    _patch_inode(img, "dirs/nested/a/b/c/d", loop)
    ctx, got = run(tmp_path, monkeypatch, img)
    assert any("bin/acme-tool" in w for w in ctx.warnings)
    assert any("loop" in w for w in ctx.warnings)
    assert got["README.txt"][0] == "file"
