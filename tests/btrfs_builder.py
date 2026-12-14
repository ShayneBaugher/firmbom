"""Builds small single-device btrfs images in Python (no btrfs tools on the test machine). Used by test_btrfs.py."""

from __future__ import annotations

import stat
import struct
import zlib

SB_OFF = 0x10000
NODESIZE, SECTOR = 16384, 4096
HDR, ITEM, KPTR = 101, 25, 33
L0, PHYS0, CHUNK_LEN = 0x400000, 0x100000, 0x300000  # logical start, physical start, chunk length
IMG_SIZE = PHYS0 + CHUNK_LEN
INODE_ITEM, DIR_ITEM, DIR_INDEX, EXTENT_DATA, ROOT_ITEM, CHUNK_ITEM = 1, 84, 96, 108, 132, 228


def key(o: int, t: int, off: int) -> bytes:
    return struct.pack("<QBQ", o, t, off)


class BtrfsBuilder:
    def __init__(self, num_devices: int = 1, chunk_type: int = 1, label: str = "testvol"):
        self.img = bytearray(IMG_SIZE)
        self.next_logical = L0
        self.num_devices = num_devices
        self.chunk_type = chunk_type
        self.label = label
        self.inode_items: dict[int, dict[tuple, bytes]] = {5: {}}  # tree id -> {key tuple: data}
        self.next_ino: dict[int, int] = {5: 257}
        self.dir_children: dict[tuple[int, int], list[tuple[str, tuple]]] = {(5, 256): []}
        self.tree_ids = [5]
        self.leaf_max: int | None = None
        self.mutate = None
        self.add_inode(5, 256, stat.S_IFDIR | 0o755, 0)

    # -- allocation (logical addresses inside the single chunk)
    def alloc(self, n: int, align: int = SECTOR) -> int:
        n = -(-n // align) * align
        addr = self.next_logical
        self.next_logical += n
        if self.next_logical > L0 + CHUNK_LEN:
            raise RuntimeError("image full")
        return addr

    def write_logical(self, addr: int, data: bytes) -> None:
        phys = PHYS0 + (addr - L0)
        self.img[phys: phys + len(data)] = data

    # -- tree blocks
    def leaf(self, items: list[tuple[tuple, bytes]], owner: int = 1, addr: int | None = None) -> int:
        addr = addr if addr is not None else self.alloc(NODESIZE, NODESIZE)
        buf = bytearray(NODESIZE)
        struct.pack_into("<Q", buf, 48, addr)
        struct.pack_into("<Q", buf, 80, 7)
        struct.pack_into("<Q", buf, 88, owner)
        struct.pack_into("<I", buf, 96, len(items))
        buf[100] = 0
        end = NODESIZE - HDR
        for i, (k, data) in enumerate(items):
            end -= len(data)
            buf[HDR + end: HDR + end + len(data)] = data
            p = HDR + i * ITEM
            buf[p: p + 17] = key(*k)
            struct.pack_into("<II", buf, p + 17, end, len(data))
        self.write_logical(addr, bytes(buf))
        return addr

    def node(self, children: list[tuple[tuple, int]], level: int, owner: int = 1) -> int:
        addr = self.alloc(NODESIZE, NODESIZE)
        buf = bytearray(NODESIZE)
        struct.pack_into("<Q", buf, 48, addr)
        struct.pack_into("<Q", buf, 80, 7)
        struct.pack_into("<Q", buf, 88, owner)
        struct.pack_into("<I", buf, 96, len(children))
        buf[100] = level
        for i, (k, ptr) in enumerate(children):
            p = HDR + i * KPTR
            buf[p: p + 17] = key(*k)
            struct.pack_into("<QQ", buf, p + 17, ptr, 7)
        self.write_logical(addr, bytes(buf))
        return addr

    def tree(self, items: dict[tuple, bytes], owner: int = 1) -> tuple[int, int]:
        """Write a tree; returns (root address, level). With ``leaf_max`` set, several leaves and a node."""
        ordered = sorted(items.items())
        if not self.leaf_max or len(ordered) <= self.leaf_max:
            return self.leaf(ordered, owner), 0
        leaves = []
        for i in range(0, len(ordered), self.leaf_max):
            part = ordered[i: i + self.leaf_max]
            leaves.append((part[0][0], self.leaf(part, owner)))
        level, cur = 1, leaves
        while len(cur) > 1:
            nxt = []
            for i in range(0, len(cur), self.leaf_max):
                part = cur[i: i + self.leaf_max]
                nxt.append((part[0][0], self.node(part, level, owner)))
            cur, level = nxt, level + 1
        return cur[0][1], self._level_of(cur[0][1])

    def _level_of(self, addr: int) -> int:
        return self.img[PHYS0 + (addr - L0) + 100]

    # -- inodes and files
    def add_inode(self, tree: int, ino: int, mode: int, size: int, mtime: int = 1_700_000_000) -> None:
        raw = bytearray(160)
        struct.pack_into("<Q", raw, 16, size)
        struct.pack_into("<I", raw, 40, 1)
        struct.pack_into("<I", raw, 52, mode)
        struct.pack_into("<qI", raw, 136, mtime, 0)
        self.inode_items[tree][(ino, INODE_ITEM, 0)] = bytes(raw)

    def new_ino(self, tree: int) -> int:
        n = self.next_ino[tree]
        self.next_ino[tree] += 1
        return n

    def link(self, tree: int, parent: int, name: str, ino: int, ltype: int = INODE_ITEM, *, index: bool = True,
             item: bool = False) -> None:
        nm = name.encode("utf-8", "surrogateescape")
        raw = key(ino, ltype, 0) + struct.pack("<QHHB", 7, 0, len(nm), 1) + nm
        kids = self.dir_children.setdefault((tree, parent), [])
        idx = len(kids) + 2
        kids.append((name, (ino,)))
        if index:
            self.inode_items[tree][(parent, DIR_INDEX, idx)] = raw
        if item:
            self.inode_items[tree][(parent, DIR_ITEM, zlib.crc32(nm))] = raw

    def mkdir(self, tree: int, parent: int, name: str, **kw) -> int:
        ino = self.new_ino(tree)
        self.add_inode(tree, ino, stat.S_IFDIR | 0o755, 0)
        self.dir_children.setdefault((tree, ino), [])
        self.link(tree, parent, name, ino, **kw)
        return ino

    @staticmethod
    def ext_header(ram: int, comp: int, typ: int) -> bytes:
        return struct.pack("<QQBBHB", 7, ram, comp, 0, 0, typ)

    def inline(self, tree: int, ino: int, data: bytes, comp: int = 0, ram: int | None = None) -> None:
        self.inode_items[tree][(ino, EXTENT_DATA, 0)] = self.ext_header(
            len(data) if ram is None else ram, comp, 0) + data

    def regular(self, tree: int, ino: int, file_off: int, data: bytes, *, comp: int = 0, ram: int | None = None,
                offset: int = 0, num: int | None = None, disk: int | None = None, disk_len: int | None = None,
                typ: int = 1) -> int:
        """Store ``data`` (already compressed when ``comp``) as one extent item at ``file_off``."""
        addr = self.alloc(len(data) or 1) if disk is None else disk
        if disk is None:
            self.write_logical(addr, data)
        ram = ram if ram is not None else len(data)
        num = num if num is not None else ram - offset
        self.inode_items[tree][(ino, EXTENT_DATA, file_off)] = self.ext_header(ram, comp, typ) + struct.pack(
            "<QQQQ", addr, len(data) if disk_len is None else disk_len, offset, num)
        return addr

    def add_file(self, tree: int, parent: int, name: str, data: bytes, mode: int = stat.S_IFREG | 0o644) -> int:
        ino = self.new_ino(tree)
        self.add_inode(tree, ino, mode, len(data))
        if len(data) <= 1024:
            if data:
                self.inline(tree, ino, data)
        else:
            self.regular(tree, ino, 0, data)
        self.link(tree, parent, name, ino)
        return ino

    def add_symlink(self, tree: int, parent: int, name: str, target: str) -> int:
        ino = self.new_ino(tree)
        self.add_inode(tree, ino, stat.S_IFLNK | 0o777, len(target))
        self.inline(tree, ino, target.encode())
        self.link(tree, parent, name, ino)
        return ino

    def new_subvol(self, parent_tree: int, parent: int, name: str) -> int:
        tid = 256 + len(self.tree_ids)
        self.tree_ids.append(tid)
        self.inode_items[tid] = {}
        self.next_ino[tid] = 257
        self.dir_children[(tid, 256)] = []
        self.add_inode(tid, 256, stat.S_IFDIR | 0o755, 0)
        self.link(parent_tree, parent, name, tid, ltype=ROOT_ITEM)
        return tid

    # -- finish
    def finish(self) -> bytes:
        root_items: dict[tuple, bytes] = {}
        for tid in self.tree_ids:
            addr, level = self.tree(self.inode_items[tid], owner=tid)
            ri = bytearray(439)
            struct.pack_into("<Q", ri, 168, 256)
            struct.pack_into("<Q", ri, 176, addr)
            ri[238] = level
            root_items[(tid, ROOT_ITEM, 0)] = bytes(ri)
        # default subvolume pointer
        nm = b"default"
        root_items[(6, DIR_ITEM, zlib.crc32(nm))] = key(5, ROOT_ITEM, MAX64) + struct.pack("<QHHB", 7, 0, len(nm), 1) + nm
        root_addr, root_level = self.tree(root_items)
        chunk = bytearray(48 + 32)
        struct.pack_into("<QQQQIII", chunk, 0, CHUNK_LEN, 2, 0x10000, self.chunk_type, 4096, 4096, 4096)
        struct.pack_into("<HH", chunk, 44, 1, 1)
        struct.pack_into("<QQ", chunk, 48, 1, PHYS0)
        chunk_items = {(256, CHUNK_ITEM, L0): bytes(chunk)}
        chunk_root, chunk_level = self.tree(chunk_items, owner=3)
        self.write_sb(root_addr, root_level, chunk_root, chunk_level, bytes(chunk))
        if self.mutate:
            self.mutate(self.img)
        return bytes(self.img)

    def write_sb(self, root, root_level, chunk_root, chunk_level, chunk: bytes) -> None:
        sb = bytearray(4096)
        sb[32:48] = bytes(range(16))
        struct.pack_into("<Q", sb, 48, SB_OFF)
        sb[64:72] = b"_BHRfS_M"
        struct.pack_into("<QQQQ", sb, 72, 7, root, chunk_root, 0)
        struct.pack_into("<Q", sb, 112, IMG_SIZE)
        struct.pack_into("<Q", sb, 128, 6)
        struct.pack_into("<Q", sb, 136, self.num_devices)
        struct.pack_into("<III", sb, 144, SECTOR, NODESIZE, NODESIZE)
        sys_arr = key(256, CHUNK_ITEM, L0) + chunk
        struct.pack_into("<I", sb, 160, len(sys_arr))
        sb[198] = root_level
        sb[199] = chunk_level
        struct.pack_into("<Q", sb, 201, 1)
        sb[299: 299 + len(self.label)] = self.label.encode()
        sb[0x32B: 0x32B + len(sys_arr)] = sys_arr
        self.img[SB_OFF: SB_OFF + 4096] = sb


MAX64 = (1 << 64) - 1
