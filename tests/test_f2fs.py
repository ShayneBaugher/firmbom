"""F2FS handler: images built in Python (no f2fs-tools on the test machine): checkpoint selection, NAT blocks and
journal, inline data and dentries, direct / indirect nodes, holes, and hostile structures."""

from __future__ import annotations

import stat
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import f2fs

BLK = 4096
LBPS = 9
BPS = 1 << LBPS
CP_BLK, NAT_BLK, MAIN_BLK = 512, 2048, 4096


def dentry_block(entries: list[tuple[int, int, bytes]]) -> bytes:
    blk = bytearray(BLK)
    slot = 0
    for ino, ftype, name in entries:
        slots = (len(name) + 7) // 8
        for s in range(slot, slot + slots):
            blk[s >> 3] |= 1 << (s & 7)
        struct.pack_into("<IIHB", blk, 30 + slot * 11, 0, ino, len(name), ftype)
        blk[2384 + slot * 8: 2384 + slot * 8 + len(name)] = name
        slot += slots
    return bytes(blk)


class F2fsBuilder:
    def __init__(self):
        self.img = bytearray((MAIN_BLK + 600) * BLK)
        self.next_blk = MAIN_BLK
        self.next_nid = 4
        self.nat: dict[int, int] = {}
        self.journal: dict[int, int] = {}
        self.use_set1 = False
        self.root_nid = 3
        self.cp_ver = 5
        self.total_blocks = len(self.img) // BLK

    def alloc(self, data: bytes = b"") -> int:
        addr = self.next_blk
        self.next_blk += 1
        self.img[addr * BLK: addr * BLK + len(data)] = data
        return addr

    def inode_node(self, nid, mode, size, *, addrs=(), nids=(0, 0, 0, 0, 0), inline=0, advise=0, flags=0,
                   inline_bytes=b"", extra=0, ino_for_footer=None) -> int:
        raw = bytearray(BLK)
        struct.pack_into("<HBB", raw, 0, mode, advise, inline | (0x20 if extra else 0))
        struct.pack_into("<Q", raw, 16, size)
        struct.pack_into("<Q", raw, 48, 1_700_000_000)
        struct.pack_into("<I", raw, 80, flags)
        if extra:
            struct.pack_into("<H", raw, 360, extra)
        base = 360 + extra
        if inline_bytes:
            raw[base + 4: base + 4 + len(inline_bytes)] = inline_bytes
        for i, a in enumerate(addrs):
            struct.pack_into("<I", raw, base + 4 * i, a)
        struct.pack_into("<5I", raw, 4052, *nids)
        struct.pack_into("<II", raw, 4072, nid, nid if ino_for_footer is None else ino_for_footer)
        addr = self.alloc(bytes(raw))
        self.nat[nid] = addr
        return addr

    def direct_node(self, nid, addrs) -> int:
        raw = bytearray(BLK)
        struct.pack_into(f"<{len(addrs)}I", raw, 0, *addrs)
        struct.pack_into("<II", raw, 4072, nid, 0)
        a = self.alloc(bytes(raw))
        self.nat[nid] = a
        return a

    def indirect_node(self, nid, nids) -> int:
        raw = bytearray(BLK)
        struct.pack_into(f"<{len(nids)}I", raw, 0, *nids)
        struct.pack_into("<II", raw, 4072, nid, 0)
        a = self.alloc(bytes(raw))
        self.nat[nid] = a
        return a

    def nid(self) -> int:
        n = self.next_nid
        self.next_nid += 1
        return n

    def file(self, data: bytes, mode=stat.S_IFREG | 0o644, **kw) -> int:
        nid = self.nid()
        blocks = [self.alloc(data[i: i + BLK]) for i in range(0, len(data), BLK)]
        self.inode_node(nid, mode, len(data), addrs=blocks, **kw)
        return nid

    def inline_file(self, data: bytes, mode=stat.S_IFREG | 0o644) -> int:
        nid = self.nid()
        self.inode_node(nid, mode, len(data), inline=f2fs.INLINE_DATA, inline_bytes=data)
        return nid

    def directory(self, nid: int, entries: list[tuple[int, int, bytes]]) -> None:
        blk = self.alloc(dentry_block([(0, 2, b"."), (nid, 2, b"..")] + entries))
        self.inode_node(nid, stat.S_IFDIR | 0o755, BLK, addrs=[blk])

    def finish(self) -> bytes:
        img = self.img
        sb = bytearray(3072)
        struct.pack_into("<I", sb, 0, f2fs.MAGIC)
        struct.pack_into("<I", sb, 16, 12)
        struct.pack_into("<I", sb, 20, LBPS)
        struct.pack_into("<Q", sb, 36, self.total_blocks)
        struct.pack_into("<IIII", sb, 76, CP_BLK, 1024, NAT_BLK, 0)
        struct.pack_into("<I", sb, 92, MAIN_BLK)
        struct.pack_into("<III", sb, 96, self.root_nid, 1, 2)
        sb[124:124 + 10] = "voll".encode("utf-16-le") + b"\0\0"
        img[1024: 1024 + len(sb)] = sb
        # NAT
        for nid, addr in self.nat.items():
            if nid in self.journal:
                continue
            blk = NAT_BLK + (nid // 455) + (BPS if self.use_set1 else 0)
            struct.pack_into("<BII", img, blk * BLK + (nid % 455) * 9, 0, nid, addr)
        # two checkpoint packs: the older one is garbage-but-consistent, the newer is the real one
        for pack, ver in ((CP_BLK, self.cp_ver), (CP_BLK + BPS, self.cp_ver - 1)):
            hdr = bytearray(BLK)
            struct.pack_into("<Q", hdr, 0, ver)
            struct.pack_into("<I", hdr, 132, f2fs.CP_COMPACT_SUM)
            struct.pack_into("<I", hdr, 136, 3)
            struct.pack_into("<I", hdr, 140, 1)
            struct.pack_into("<II", hdr, 156, 64, 64)
            if self.use_set1 and ver == self.cp_ver:
                hdr[192 + 64] |= 0x80  # NAT block 0 uses the second copy
            img[pack * BLK: pack * BLK + BLK] = hdr
            summ = bytearray(BLK)
            if ver == self.cp_ver:
                items = list(self.journal.items())
                struct.pack_into("<H", summ, 0, len(items))
                for i, (nid, addr) in enumerate(items):
                    struct.pack_into("<IBII", summ, 2 + 13 * i, nid, 0, nid, addr)
            img[(pack + 1) * BLK: (pack + 2) * BLK] = summ
            struct.pack_into("<Q", img, (pack + 2) * BLK, ver)
        return bytes(img)


def scan(tmp_path: Path, img: Path):
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out = {}
    for n in tree.nodes:
        if n.parent is None or not n.path.startswith(prefix):
            continue
        rel = n.path[len(prefix):]
        if n.kind == "file":
            out[rel] = ("file", tree.blob_path(n).read_bytes())
        elif n.kind == "symlink":
            out[rel] = ("symlink", n.link_target)
        elif n.kind == "dir":
            out[rel] = ("dir", None)
        else:
            out[rel] = ("other", n.meta.get("type"))
    return tree, out


def warns(tree):
    return [w for n in tree.nodes for w in n.meta.get("warnings", [])]


BIG = bytes(range(256)) * 50  # 12800 bytes: four blocks


def basic(b: F2fsBuilder) -> None:
    sub = b.nid()
    f1 = b.file(BIG)
    f2 = b.inline_file(b"tiny inline")
    ln = b.inline_file(b"big", mode=stat.S_IFLNK | 0o777)
    inner = b.file(b"inner file")
    b.directory(sub, [(inner, 1, b"inner.txt")])
    b.directory(b.root_nid, [(f1, 1, b"big"), (f2, 1, b"tiny"), (ln, 7, b"link"), (sub, 2, b"sub"),
                             (f2, 1, b"a-name-longer-than-eight-bytes.txt")])


def build(b: F2fsBuilder, tmp_path: Path) -> Path:
    img = tmp_path / "t.f2fs"
    img.write_bytes(b.finish())
    return img


def test_f2fs_roundtrip(tmp_path):
    b = F2fsBuilder()
    basic(b)
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["big"] == ("file", BIG)
    assert out["tiny"] == ("file", b"tiny inline")
    assert out["link"] == ("symlink", "big")
    assert out["sub/inner.txt"] == ("file", b"inner file")
    assert out["a-name-longer-than-eight-bytes.txt"] == ("file", b"tiny inline")
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "f2fs" and root.meta["format_info"]["volume_name"] == "voll"
    assert not warns(tree)


def test_f2fs_nat_journal_and_second_nat_copy(tmp_path):
    b = F2fsBuilder()
    basic(b)
    b.journal[4] = b.nat[4]  # the first file's node address only exists in the journal
    b.use_set1 = True
    _t, out = scan(tmp_path, build(b, tmp_path))
    assert out["sub/inner.txt"] == ("file", b"inner file")
    assert any(v == ("file", b"tiny inline") for v in out.values())


def test_f2fs_direct_node_and_holes(tmp_path):
    b = F2fsBuilder()
    nid, d0 = b.nid(), b.nid()
    a_in = b.alloc(b"I" * BLK)
    a_d0 = b.alloc(b"D" * BLK)
    b.direct_node(d0, [0, 0, 0, a_d0])
    b.inode_node(nid, stat.S_IFREG | 0o644, (923 + 4) * BLK, addrs=[a_in], nids=(d0, 0, 0, 0, 0))
    b.directory(b.root_nid, [(nid, 1, b"sparse")])
    _t, out = scan(tmp_path, build(b, tmp_path))
    kind, body = out["sparse"]
    assert kind == "file" and len(body) == (923 + 4) * BLK
    assert body[:BLK] == b"I" * BLK
    assert body[(923 + 3) * BLK:] == b"D" * BLK
    assert not any(body[BLK: (923 + 3) * BLK])


def test_f2fs_double_indirect_mapping(tmp_path):
    b = F2fsBuilder()
    nid = b.nid()
    a_far = b.alloc(b"F" * BLK)
    a_ind2 = b.alloc(b"G" * BLK)
    dn, ind, dbl, ind2, dn2 = b.nid(), b.nid(), b.nid(), b.nid(), b.nid()
    b.direct_node(dn, [0] * 5 + [a_far])
    b.indirect_node(ind, [dn])
    b.indirect_node(dbl, [ind])
    b.direct_node(dn2, [a_ind2])
    b.indirect_node(ind2, [0, dn2])
    first_dbl = 923 + 2 * 1018 + 2 * 1018 * 1018
    first_ind = 923 + 2 * 1018
    b.inode_node(nid, stat.S_IFREG | 0o644, (first_dbl + 6) * BLK, nids=(0, 0, ind2, 0, dbl))
    b.directory(b.root_nid, [(nid, 1, b"f")])
    fs = f2fs._F2fs(__import__("io").BytesIO(b.finish()), 0, len(b.img))
    ino = fs.inode(nid)
    pos, found = 0, {}
    for addr, run in fs.runs(ino, first_dbl + 6):
        if addr:
            found[pos] = addr
        pos += run
    assert pos == first_dbl + 6
    assert found == {first_ind + 1018 + 0: a_ind2, first_dbl + 5: a_far}

def test_f2fs_inline_dentry(tmp_path):
    b = F2fsBuilder()
    f = b.inline_file(b"in an inline dir")
    room = 4 * (923 - 1)
    nr = room * 8 // (19 * 8 + 1)
    bm = (nr + 7) // 8
    reserved = room - (19 * nr + bm)
    area = bytearray(room)
    for slot, (ino, name) in enumerate([(b.root_nid, b"."), (b.root_nid, b".."), (f, b"inl.txt")]):
        area[slot >> 3] |= 1 << (slot & 7)
        struct.pack_into("<IIHB", area, bm + reserved + slot * 11, 0, ino, len(name), 1)
        o = bm + reserved + 11 * nr + slot * 8
        area[o: o + len(name)] = name
    b.inode_node(b.root_nid, stat.S_IFDIR | 0o755, BLK, inline=f2fs.INLINE_DENTRY, inline_bytes=bytes(area))
    _t, out = scan(tmp_path, build(b, tmp_path))
    assert out["inl.txt"] == ("file", b"in an inline dir")


def test_f2fs_encrypted_and_compressed_are_reported(tmp_path):
    b = F2fsBuilder()
    enc = b.file(b"secret", advise=f2fs.FADVISE_ENCRYPT)
    comp = b.file(b"zzzz", flags=f2fs.F2FS_COMPR_FL)
    ok = b.inline_file(b"fine")
    b.directory(b.root_nid, [(enc, 1, b"enc"), (comp, 1, b"comp"), (ok, 1, b"ok")])
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["ok"] == ("file", b"fine")
    assert out["enc"] == ("other", "encrypted") and out["comp"] == ("other", "unsupported-compression")
    assert len([w for w in warns(tree)]) >= 2


def test_f2fs_after_a_prefix_is_carved(tmp_path):
    b = F2fsBuilder()
    basic(b)
    img = tmp_path / "t.bin"
    img.write_bytes(b"\xAA" * 65536 + b.finish())
    _t, out = scan(tmp_path, img)
    assert any(v == ("file", b"tiny inline") for v in out.values())


# ------------------------------------------------------------------------------ hostile input

def test_f2fs_directory_loop(tmp_path):
    b = F2fsBuilder()
    sub = b.nid()
    f = b.inline_file(b"x")
    b.directory(sub, [(f, 1, b"f"), (b.root_nid, 2, b"back")])
    b.directory(b.root_nid, [(sub, 2, b"d")])
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["d/f"] == ("file", b"x")
    assert any("loop" in w for w in warns(tree))


def test_f2fs_block_address_outside_image_and_huge_size(tmp_path):
    b = F2fsBuilder()
    nid = b.nid()
    b.inode_node(nid, stat.S_IFREG | 0o644, 3 * BLK, addrs=[10**8, f2fs.NEW_ADDR])
    huge = b.nid()
    b.inode_node(huge, stat.S_IFREG | 0o644, 1 << 60, addrs=[])
    ok = b.inline_file(b"fine")
    b.directory(b.root_nid, [(nid, 1, b"bad"), (huge, 1, b"huge"), (ok, 1, b"ok")])
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["ok"] == ("file", b"fine")
    assert out["bad"][0] == "file" and not any(out["bad"][1])
    assert out["huge"] == ("other", "too-large")
    assert any("bad" in w and "outside the image" in w for w in warns(tree))


def test_f2fs_node_footer_mismatch_and_missing_node(tmp_path):
    b = F2fsBuilder()
    ok = b.inline_file(b"fine")
    liar = b.nid()
    b.inode_node(liar, stat.S_IFREG | 0o644, 1, inline=f2fs.INLINE_DATA, inline_bytes=b"x")
    b.nat[liar] = b.nat[ok]  # the NAT sends this node id to another node's block
    b.directory(b.root_nid, [(ok, 1, b"ok"), (liar, 1, b"liar"), (999, 1, b"missing")])
    tree, out = scan(tmp_path, build(b, tmp_path))
    assert out["ok"] == ("file", b"fine") and "liar" not in out and "missing" not in out
    assert len(warns(tree)) >= 2


def test_f2fs_garbage_and_truncation(tmp_path):
    b = F2fsBuilder()
    basic(b)
    raw = bytearray(b.finish())
    struct.pack_into("<I", raw, 1024 + 20, 99)  # log_blocks_per_seg out of range
    img = tmp_path / "bad.f2fs"
    img.write_bytes(bytes(raw))
    _t, out = scan(tmp_path / "a", img)
    assert "big" not in out
    cut = tmp_path / "cut.f2fs"
    cut.write_bytes(b.finish()[: (MAIN_BLK + 3) * BLK])
    scan(tmp_path / "b", cut)  # must not raise


def test_f2fs_probe_rejects_non_f2fs(tmp_path):
    img = tmp_path / "x.bin"
    img.write_bytes(bytes(8192))
    with open(img, "rb") as f:
        assert f2fs.F2fs().probe(f, 0, 8192) is None
