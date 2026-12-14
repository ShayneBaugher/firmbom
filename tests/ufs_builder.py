"""Builds small UFS1 / UFS2 images in Python (no BSD tools on the test machine). Used by test_ufs.py."""

from __future__ import annotations

import stat
import struct

BSIZE, FSIZE, FRAG, FRAGSHIFT = 4096, 1024, 4, 2
IBLKNO = 192  # frags from the start of a cylinder group to its inode blocks (past the 64 KiB superblock)


class UfsBuilder:
    def __init__(self, ufs2: bool = True, e: str = "<", ncg: int = 2, fpg: int = 4096, ipg: int = 32,
                 sb_rel: int | None = None):
        self.ufs2, self.e, self.ncg, self.fpg, self.ipg = ufs2, e, ncg, fpg, ipg
        self.isize = 256 if ufs2 else 128
        self.inopb = BSIZE // self.isize
        self.nindir = BSIZE // (8 if ufs2 else 4)
        self.sb_rel = sb_rel if sb_rel is not None else (65536 if ufs2 else 8192)
        self.img = bytearray(fpg * ncg * FSIZE)
        self.next_ino = 3
        self.inodes: dict[int, bytes] = {}
        self.alloc = {c: IBLKNO + (ipg // self.inopb) * FRAG for c in range(ncg)}
        self.alloc_cg = 0
        self.names: dict[int, dict[str, int]] = {2: {}}
        self.dirs: set[int] = {2}
        self.inode_args: dict[int, dict] = {}
        self.maxsymlinklen = 120 if ufs2 else 60
        self.inodefmt = 2

    # -- allocation
    def frags(self, n: int) -> int:
        """Allocate n frags (rounded up to whole blocks); return the absolute frag address."""
        for _ in range(self.ncg):
            cg = self.alloc_cg
            cur = self.alloc[cg]
            n_r = -(-n // FRAG) * FRAG
            if cur + n_r <= self.fpg:
                self.alloc[cg] = cur + n_r
                return cg * self.fpg + cur
            self.alloc_cg = (cg + 1) % self.ncg
        raise RuntimeError("image full")

    def put_block(self, data: bytes) -> int:
        addr = self.frags(-(-len(data) // FSIZE) or 1)
        self.img[addr * FSIZE: addr * FSIZE + len(data)] = data
        return addr

    def ptrs_pack(self, ptrs: list[int]) -> bytes:
        return struct.pack(self.e + f"{len(ptrs)}{'q' if self.ufs2 else 'i'}", *ptrs)

    # -- file data -> 15 pointers
    def build_tree(self, addrs: dict[int, int]) -> list[int]:
        """addrs: logical block -> data frag address. Returns the 15 inode pointers."""
        ptrs = [0] * 15
        n = self.nindir
        node_of: dict[tuple, dict[int, int]] = {}
        for lbn, addr in addrs.items():
            if lbn < 12:
                ptrs[lbn] = addr
                continue
            rem = lbn - 12
            if rem < n:
                node_of.setdefault((1, 12), {})[rem] = addr
            elif rem - n < n * n:
                r = rem - n
                node_of.setdefault((2, 12 + 1, r // n), {})[r % n] = addr
            else:
                r = rem - n - n * n
                node_of.setdefault((3, 12 + 2, r // (n * n), (r // n) % n), {})[r % n] = addr
        # level-1 leaf blocks
        def leaf(m: dict[int, int]) -> int:
            arr = [0] * n
            for k, v in m.items():
                arr[k] = v
            return self.put_block(self.ptrs_pack(arr))

        if (1, 12) in node_of:
            ptrs[12] = leaf(node_of[(1, 12)])
        dbl: dict[int, dict[int, int]] = {}
        for key, m in node_of.items():
            if key[0] == 2:
                dbl.setdefault(0, {})[key[2]] = leaf(m)
        if dbl:
            ptrs[13] = leaf(dbl[0])
        tri2: dict[int, dict[int, int]] = {}
        for key, m in node_of.items():
            if key[0] == 3:
                tri2.setdefault(key[2], {})[key[3]] = leaf(m)
        if tri2:
            top = {i: leaf(m) for i, m in tri2.items()}
            ptrs[14] = leaf(top)
        return ptrs

    def file_ptrs(self, data: bytes) -> list[int]:
        addrs = {}
        for i in range(0, len(data), BSIZE):
            addrs[i // BSIZE] = self.put_block(data[i: i + BSIZE])
        return self.build_tree(addrs)

    # -- inodes
    def set_inode(self, ino: int, mode: int, size: int, ptrs: list[int], area: bytes | None = None,
                  mtime: int = 1_700_000_000, blocks: int | None = None) -> None:
        e = self.e
        raw = bytearray(self.isize)
        if blocks is None:
            blocks = 1 if any(ptrs) else 0
        if self.ufs2:
            struct.pack_into(e + "Hh", raw, 0, mode, 1)
            struct.pack_into(e + "QQ", raw, 16, size, blocks)
            struct.pack_into(e + "q", raw, 40, mtime)
            if area is not None:
                raw[112:112 + len(area)] = area
            else:
                struct.pack_into(e + "15q", raw, 112, *ptrs)
        else:
            struct.pack_into(e + "Hh", raw, 0, mode, 1)
            struct.pack_into(e + "Q", raw, 8, size)
            struct.pack_into(e + "i", raw, 24, mtime)
            struct.pack_into(e + "I", raw, 104, blocks)
            if area is not None:
                raw[40:40 + len(area)] = area
            else:
                struct.pack_into(e + "15i", raw, 40, *ptrs)
        self.inodes[ino] = bytes(raw)

    def new_ino(self) -> int:
        ino = self.next_ino
        self.next_ino += 1
        return ino

    # -- namespace
    def mkdir(self, parent: int, name: str) -> int:
        ino = self.new_ino()
        self.names[ino] = {}
        self.dirs.add(ino)
        self.names[parent][name] = ino
        return ino

    def add(self, parent: int, name: str, data: bytes) -> int:
        ino = self.new_ino()
        self.set_inode(ino, stat.S_IFREG | 0o644, len(data), self.file_ptrs(data))
        self.names[parent][name] = ino
        return ino

    def add_raw(self, parent: int, name: str, mode: int, size: int, ptrs: list[int], **kw) -> int:
        ino = self.new_ino()
        self.set_inode(ino, mode, size, ptrs, **kw)
        self.names[parent][name] = ino
        return ino

    def symlink(self, parent: int, name: str, target: str, fast: bool = True) -> int:
        t = target.encode()
        if fast:
            return self.add_raw(parent, name, stat.S_IFLNK | 0o777, len(t), [0] * 15, area=t, blocks=0)
        return self.add_raw(parent, name, stat.S_IFLNK | 0o777, len(t), self.file_ptrs(t), blocks=1)

    def dir_bytes(self, ino: int, parent: int) -> bytes:
        ents = [(ino, b"."), (parent, b"..")] + [(i, n.encode("utf-8", "surrogateescape"))
                                                  for n, i in self.names[ino].items()]
        out = bytearray()
        blk = bytearray()
        for k, (i, n) in enumerate(ents):
            rec = 8 + (len(n) + 1 + 3) // 4 * 4
            if len(blk) + rec > 512:
                self._pad(blk)
                out += blk
                blk = bytearray()
            rec_b = bytearray(rec)
            struct.pack_into(self.e + "IH", rec_b, 0, i, rec)
            rec_b[6] = 0
            rec_b[7] = len(n)
            rec_b[8:8 + len(n)] = n
            blk += rec_b
        self._pad(blk)
        out += blk
        return bytes(out)

    def _pad(self, blk: bytearray) -> None:
        """Make the last record of a 512-byte chunk extend to the end of it."""
        if not blk:
            return
        # find the last record
        pos = 0
        last = 0
        while pos < len(blk):
            last = pos
            pos += struct.unpack_from(self.e + "IH", blk, pos)[1]
        struct.pack_into(self.e + "H", blk, last + 4, 512 - last)
        blk += bytes(512 - len(blk))

    def finish(self, parents: dict[int, int] | None = None) -> bytes:
        parent_of = {2: 2}
        for d, ents in self.names.items():
            for n, i in ents.items():
                if i in self.dirs:
                    parent_of[i] = d
        for d in sorted(self.dirs):
            data = self.dir_bytes(d, parent_of.get(d, 2))
            self.set_inode(d, stat.S_IFDIR | 0o755, len(data), self.file_ptrs(data))
        for ino, raw in self.inodes.items():
            cg, idx = divmod(ino, self.ipg)
            frag = cg * self.fpg + IBLKNO + (idx // self.inopb) * FRAG
            off = frag * FSIZE + (idx % self.inopb) * self.isize
            self.img[off:off + self.isize] = raw
        self.write_sb()
        return bytes(self.img)

    def write_sb(self) -> None:
        e = self.e
        sb = bytearray(1536)

        def i32(o, v):
            struct.pack_into(e + "i", sb, o, v)

        i32(8, self.sb_rel // FSIZE)
        i32(12, 16)
        i32(16, IBLKNO)
        i32(20, IBLKNO + 64)
        i32(28, -1)
        i32(36, self.fpg * self.ncg)
        struct.pack_into(e + "I", sb, 44, self.ncg)
        i32(48, BSIZE)
        i32(52, FSIZE)
        i32(56, FRAG)
        i32(96, FRAGSHIFT)
        i32(116, self.nindir)
        i32(120, self.inopb)
        struct.pack_into(e + "I", sb, 184, self.ipg)
        i32(188, self.fpg)
        sb[212:212 + 6] = b"/mnt/x"
        if self.ufs2:
            sb[680:680 + 4] = b"vol1"
            struct.pack_into(e + "q", sb, 1000, self.sb_rel)
            struct.pack_into(e + "q", sb, 1080, self.fpg * self.ncg)
        i32(1320, self.maxsymlinklen)
        i32(1324, self.inodefmt)
        struct.pack_into(e + "I", sb, 1372, 0x19540119 if self.ufs2 else 0x011954)
        self.img[self.sb_rel: self.sb_rel + len(sb)] = sb
