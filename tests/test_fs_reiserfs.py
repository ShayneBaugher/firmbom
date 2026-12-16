"""ReiserFS 3.6: image made by mkreiserfs 3.6.27 and populated by the Linux 6.8 reiserfs driver (QEMU guest, see
tests/fixtures/fs2/README.md); every entry is compared with a manifest of the source tree. A 3.5 volume is checked
empty only (the 6.8 kernel would not mount the mkreiserfs 3.5 image, so no populated 3.5 reference exists)."""

from __future__ import annotations

import random
import struct

from firmbom.extract.handlers import fs_reiserfs
from test_fs_sparse import SparseImage, compare, direct, load_xz, manifest


def run(tmp_path, monkeypatch, img):
    return direct(tmp_path, fs_reiserfs.ReiserFs(), img, monkeypatch, fs_reiserfs)


def test_reiserfs_matches_the_source_tree(tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, load_xz("reiserfs-3.6"))
    want = manifest("reiserfs")
    assert len(want) > 500 and compare(got, want) == []
    assert ctx.meta["label"] == "ACMEVOL" and ctx.meta["reiserfs_magic"] == "ReIsEr2Fs"
    assert not ctx.warnings
    assert set(got) - set(want) == {".reiserfs_priv"}  # the kernel's private xattr directory


def test_reiserfs_old_format_empty_volume(tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, load_xz("reiserfs-3.5-empty"))
    assert got == {} and ctx.meta["reiserfs_magic"] == "ReIsErFs"


def test_reiserfs_truncated_image_is_reported(tmp_path, monkeypatch):
    img = load_xz("reiserfs-3.6").copy(40 << 20)
    ctx, got = run(tmp_path, monkeypatch, img)
    assert any("shorter" in w for w in ctx.warnings)


def test_reiserfs_random_data_is_not_reiserfs():
    rnd = random.Random(11)
    data = bytes(rnd.getrandbits(8) for _ in range(70000))
    img = SparseImage(len(data))
    img.patch(0, data)
    assert fs_reiserfs.ReiserFs().probe(img, 0, len(data)) is None
    img = SparseImage(70000)
    img.patch(65536 + 52, b"ReIsEr2Fs")  # bare magic
    assert fs_reiserfs.ReiserFs().probe(img, 0, 70000) is None


def _stat_ref(img, name):
    fs = fs_reiserfs._Reiser(img, 0, img.size)

    class C:
        def check(self):
            pass
    fs.load(C())
    key = dict(fs.entries(fs_reiserfs.ROOT))[name.encode()]
    return fs, key, fs.objs[key]["stat"]


def test_reiserfs_absurd_size_and_missing_stat(tmp_path, monkeypatch):
    img = load_xz("reiserfs-3.6")
    fs, key, ref = _stat_ref(img, "README.txt")
    img.patch(ref[0] * fs.bs + ref[1] + 8, struct.pack("<Q", 1 << 50))  # v2 stat data: size at +8
    ctx, got = run(tmp_path, monkeypatch, img)
    assert got["README.txt"][0] == "other" and got["etc/acme.conf"][0] == "file"


def test_reiserfs_damaged_leaf_keeps_the_rest(tmp_path, monkeypatch):
    img = load_xz("reiserfs-3.6")
    fs, key, ref = _stat_ref(img, "README.txt")
    other = next(o["stat"][0] for k, o in sorted(fs.objs.items()) if o["stat"] and o["stat"][0] != ref[0])
    img.patch(other * fs.bs, struct.pack("<H", 0x7777))  # another leaf's level field
    ctx, got = run(tmp_path, monkeypatch, img)
    assert any("bad tree node" in w for w in ctx.warnings) and got["README.txt"][0] == "file"
    assert 0 < len(got) < 500
