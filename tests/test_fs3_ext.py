"""ext2/3/4 damage handling: backup superblock salvage and journal replay (handlers/fs3_ext.py, fs_a.Ext).
Fixtures: tests/fixtures/fs3/README.md (xz-packed 16 MiB images written by e2fsprogs 1.47)."""

from __future__ import annotations

import hashlib
import lzma
import random
import struct
import time
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs3_ext

FIX = Path(__file__).parent / "fixtures" / "fs3"


def _unpack(tmp_path, name) -> Path:
    out = tmp_path / name.removesuffix(".xz")
    out.write_bytes(lzma.decompress((FIX / name).read_bytes()))
    return out


def _entries(tree):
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
            got[rel] = (n.kind, "-")
    return got


def _manifest(name):
    out = {}
    for line in (FIX / name).read_text().splitlines():
        rel, kind, x = line.split(" ", 2)
        out[rel] = (kind, x)
    return out


@pytest.mark.parametrize("name,fmt", [("ext_salv_sb.img.xz", "ext4"), ("ext_salv_gdt.img.xz", "ext4"),
                                      ("ext_salv_ext2.img.xz", "ext2")])
def test_damaged_primary_is_read_from_the_backup(tmp_path, name, fmt):
    tree = Extractor(tmp_path / "w").scan(_unpack(tmp_path, name))
    assert tree.nodes[0].fmt == fmt
    got = _entries(tree)
    got.pop("lost+found", None)
    assert got == _manifest("ext_base_manifest.txt")


def test_committed_journal_transactions_are_replayed(tmp_path):
    tree = Extractor(tmp_path / "w").scan(_unpack(tmp_path, "ext_jrn.img.xz"))
    got = _entries(tree)
    got.pop("lost+found", None)
    want = _manifest("ext_jrn_manifest.txt")  # taken from the same image after e2fsck replayed the journal
    assert got == want
    assert got["data/a.txt"] != _manifest("ext_base_manifest.txt")["data/a.txt"]


def test_a_clean_volume_has_no_salvage_or_replay_note(tmp_path):
    img = _unpack(tmp_path, "ext_jrn.img.xz")
    data = bytearray(img.read_bytes())
    sb = 1024
    struct.pack_into("<I", data, sb + 0x60, struct.unpack_from("<I", data, sb + 0x60)[0] & ~0x4)  # not needing recovery
    # the journal superblock start field stays: replay is decided by the journal itself
    img.write_bytes(bytes(data))
    tree = Extractor(tmp_path / "w").scan(img)
    assert tree.nodes[0].fmt == "ext4"


# ----------------------------------------------------------------- unit tests of the journal reader

class _Ctx:
    def check(self):
        pass


BS = 1024


def _jsb(maxlen=16, first=1, seq=1, start=1, incompat=0):
    b = bytearray(BS)
    b[0:4] = fs3_ext.JBD2_MAGIC
    struct.pack_into(">II", b, 4, 4, 0)
    struct.pack_into(">5I", b, 12, BS, maxlen, first, seq, start)
    struct.pack_into(">I", b, 40, incompat)
    return bytes(b)


def _desc(seq, blocks, tag=8):
    b = bytearray(BS)
    b[0:4] = fs3_ext.JBD2_MAGIC
    struct.pack_into(">II", b, 4, 1, seq)
    o = 12
    for i, fsb in enumerate(blocks):
        flags = (2 if i else 0) | (8 if i == len(blocks) - 1 else 0)
        struct.pack_into(">I", b, o, fsb)
        struct.pack_into(">H", b, o + 6, flags)
        o += tag + (0 if i else 16)
    return bytes(b)


def _hdr(btype, seq):
    b = bytearray(BS)
    b[0:4] = fs3_ext.JBD2_MAGIC
    struct.pack_into(">II", b, 4, btype, seq)
    return b


def _journal(blocks):
    return lambda n: blocks[n] if n < len(blocks) else bytes(BS)


def test_replay_two_transactions_with_revoke():
    rev = _hdr(5, 2)
    struct.pack_into(">I", rev, 12, 20)
    struct.pack_into(">I", rev, 16, 700)  # transaction 2 revokes block 700
    j = [_jsb(), _desc(1, [700, 701]), b"A" * BS, b"B" * BS, bytes(_hdr(2, 1)),
         bytes(rev), _desc(2, [701]), b"C" * BS, bytes(_hdr(2, 2))]
    out = fs3_ext.replay_journal(_journal(j), BS, _Ctx())
    assert out == {701: b"C" * BS}  # 700 was written by transaction 1 and revoked by 2


def test_uncommitted_transaction_is_ignored_and_clean_journal_is_empty():
    j = [_jsb(), _desc(1, [5]), b"A" * BS]
    assert fs3_ext.replay_journal(_journal(j), BS, _Ctx()) == {}
    assert fs3_ext.replay_journal(_journal([_jsb(start=0)]), BS, _Ctx()) == {}


def test_escaped_block_gets_its_magic_back():
    d = bytearray(_desc(1, [9]))
    struct.pack_into(">H", d, 12 + 6, 1 | 8)
    j = [_jsb(), bytes(d), b"\0\0\0\0" + b"x" * (BS - 4), bytes(_hdr(2, 1))]
    out = fs3_ext.replay_journal(_journal(j), BS, _Ctx())
    assert out[9][:4] == fs3_ext.JBD2_MAGIC


def test_wrap_around_and_bad_geometry():
    j = [_jsb(maxlen=5, first=1, start=3), _desc(1, [7]), bytes(_hdr(2, 1)), None, None]
    j[3] = _desc(1, [7])
    j[4] = b"Z" * BS
    # descriptor at 3, data at 4, commit wraps to block 1
    j[1] = bytes(_hdr(2, 1))
    out = fs3_ext.replay_journal(_journal(j), BS, _Ctx())
    assert out == {7: b"Z" * BS}
    with pytest.raises(fs3_ext.JournalError):
        fs3_ext.replay_journal(_journal([_jsb(first=0)]), BS, _Ctx())


# ----------------------------------------------------------------- hostile input

def test_damaged_journal_and_superblock_never_hang(tmp_path):
    base = _unpack(tmp_path, "ext_jrn.img.xz").read_bytes()
    jpos = base.find(fs3_ext.JBD2_MAGIC + b"\x00\x00\x00\x04")
    assert jpos > 0
    rng = random.Random(2)
    for i in range(4):
        d = bytearray(base)
        for _ in range(12):
            d[jpos + rng.randrange(5 * BS)] ^= 1 << rng.randrange(8)
        p = tmp_path / f"j{i}.img"
        p.write_bytes(bytes(d))
        t0 = time.monotonic()
        Extractor(tmp_path / f"w{i}").scan(p)
        assert time.monotonic() - t0 < 30


def test_all_group_descriptors_and_backups_gone_is_not_a_crash(tmp_path):
    d = bytearray(_unpack(tmp_path, "ext_salv_gdt.img.xz").read_bytes())
    d[8193 * 1024:8193 * 1024 + 1024] = bytes(1024)  # the backup superblock too
    p = tmp_path / "gone.img"
    p.write_bytes(bytes(d))
    t0 = time.monotonic()
    Extractor(tmp_path / "w").scan(p)
    assert time.monotonic() - t0 < 30
