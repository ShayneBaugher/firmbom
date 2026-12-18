"""Btrfs (single device): superblock at 64 KiB ("_BHRfS_M"), chunk tree, root tree and the subvolume trees.

The superblock holds the logical addresses of the root tree and chunk tree and a small bootstrap array of system
chunks; the chunk tree maps every logical address to a physical one (single, DUP and RAID1-style profiles read the
first stripe; RAID0/10/5/6 are reported). Every tree is a B-tree of 25-byte item headers (key = objectid, type,
offset) in leaves and 33-byte key pointers in internal nodes, all little endian. The top-level subvolume (tree 5)
is walked from inode 256 through its DIR_INDEX items (DIR_ITEM when a directory has none); a directory entry whose
location is a ROOT_ITEM is a subvolume (or snapshot) and is walked as a directory. File data is inline or regular
EXTENT_DATA items, stored or compressed with zlib, LZO (per-sector segments) or zstd; holes and preallocated
extents read as zeros. Checksums are not verified. A multi-device filesystem, an unsupported RAID profile, or
extents whose compression cannot be decoded (zstd without the ``zstandard`` module) are reported, not guessed.
"""

from __future__ import annotations

import stat
import struct
import zlib
from bisect import bisect_right
from pathlib import Path
from typing import Any, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from . import _fsio

try:  # optional
    import zstandard as _zstd
except ImportError:  # pragma: no cover - depends on the environment
    _zstd = None
try:  # optional (a firmbom dependency)
    from lzallright import LZOCompressor as _LZO
except ImportError:  # pragma: no cover
    _LZO = None

SB_OFF = 0x10000
MAGIC = b"_BHRfS_M"
MAGIC_OFF = 64
SB_SIZE = 4096
HDR = 101
ITEM = 25
KPTR = 33
MAX_LEVEL = 8
MAX_KEY = (1 << 64) - 1

# object ids and item types
ROOT_TREE_DIR_OBJECTID, FS_TREE_OBJECTID, FIRST_FREE_OBJECTID, CHUNK_TREE_OBJECTID = 6, 5, 256, 3
INODE_ITEM, INODE_REF, XATTR_ITEM, DIR_ITEM, DIR_INDEX, EXTENT_DATA, ROOT_ITEM, CHUNK_ITEM = (
    1, 12, 24, 84, 96, 108, 132, 228)
FIRST_CHUNK_TREE_OBJECTID = 256

PROFILE_RAID0, PROFILE_RAID1, PROFILE_DUP, PROFILE_RAID10, PROFILE_RAID5, PROFILE_RAID6 = (
    0x8, 0x10, 0x20, 0x40, 0x80, 0x100)
PROFILE_RAID1C3, PROFILE_RAID1C4 = 0x200, 0x400
STRIPED = PROFILE_RAID0 | PROFILE_RAID10 | PROFILE_RAID5 | PROFILE_RAID6

COMP_NONE, COMP_ZLIB, COMP_LZO, COMP_ZSTD = 0, 1, 2, 3
COMP_NAMES = {COMP_NONE: "none", COMP_ZLIB: "zlib", COMP_LZO: "lzo", COMP_ZSTD: "zstd"}
CSUM_NAMES = {0: "crc32c", 1: "xxhash64", 2: "sha256", 3: "blake2b"}

MAX_EXTENT_RAM = 16 << 20  # btrfs extents hold at most 128 KiB of file data; anything past this is hostile
MAX_DIR_ITEMS = 4_000_000
MAX_FILE_EXTENTS = 500_000
MAX_SYMLINK = 4096
MAX_DEPTH = 512
MAX_SUBVOLS = 4096
NODE_CACHE = 512
READ_PIECE = 1 << 20


class _Bad(Exception):
    """Corrupt or out-of-bounds structure inside an otherwise plausible filesystem."""


class _Unsupported(Exception):
    """Valid structure that this reader does not decode (RAID striping, a compression without a decoder)."""


def _key(buf: bytes, pos: int) -> tuple[int, int, int]:
    oid, typ, off = struct.unpack_from("<QBQ", buf, pos)
    return oid, typ, off


class _Node:
    __slots__ = ("level", "keys", "ptrs", "items", "buf")

    def __init__(self, level: int, keys: list, ptrs: list, items: list, buf: bytes):
        self.level, self.keys, self.ptrs, self.items, self.buf = level, keys, ptrs, items, buf


class _Btrfs:
    def __init__(self, f: Any, base: int, end: int, devices: dict[int, tuple[Any, int, int]] | None = None):
        """``devices`` maps a devid to (file, base, end) for a multi-device set; ``f`` is the device whose
        superblock is read (the newest one of the set)."""
        self.f = f
        self.base = base
        self.limit = max(0, end - base)
        sb = read_at(f, base + SB_OFF, SB_SIZE)
        if len(sb) < 0x32B + 17 or sb[MAGIC_OFF:MAGIC_OFF + 8] != MAGIC:
            raise _Bad("no btrfs superblock")
        self.sb = sb
        u64 = lambda o: struct.unpack_from("<Q", sb, o)[0]  # noqa: E731
        u32 = lambda o: struct.unpack_from("<I", sb, o)[0]  # noqa: E731
        if u64(48) != SB_OFF:
            raise _Bad("superblock address field does not match its position")
        self.fsid = sb[32:48]
        self.generation = u64(72)
        self.root_addr, self.chunk_root, self.total_bytes = u64(80), u64(88), u64(112)
        self.root_dir_objectid = u64(128)
        self.num_devices = u64(136)
        self.sectorsize, self.nodesize = u32(144), u32(148)
        self.sys_chunk_size = u32(160)
        self.incompat = u64(188)
        self.csum_type = struct.unpack_from("<H", sb, 196)[0]
        self.root_level, self.chunk_root_level = sb[198], sb[199]
        self.devid = u64(201)
        self.label = sb[299:555].split(b"\0", 1)[0].decode("utf-8", "replace")
        ss, ns = self.sectorsize, self.nodesize
        if not 512 <= ss <= 65536 or ss & (ss - 1):
            raise _Bad(f"bad sector size {ss}")
        if not 4096 <= ns <= 65536 or ns & (ns - 1) or ns < ss:
            raise _Bad(f"bad node size {ns}")
        if self.total_bytes == 0 or self.root_level >= MAX_LEVEL or self.chunk_root_level >= MAX_LEVEL:
            raise _Bad("bad tree roots")
        if self.sys_chunk_size > 2048:
            raise _Bad("bad system chunk array size")
        self._cache: dict[int, _Node] = {}
        self.devices = dict(devices) if devices else {self.devid: (f, base, end)}
        # (logical start, length, type, stripes [(devid, phys offset)], stripe length, sub-stripes)
        self.chunks: list[tuple[int, int, int, list[tuple[int, int]], int, int]] = []
        self._bootstrap_chunks()
        self.load_chunk_tree()

    # -- raw access
    def pread(self, phys: int, n: int, devid: int | None = None) -> bytes:
        dev = self.devices.get(self.devid if devid is None else devid)
        if dev is None:
            raise _Unsupported(f"device {devid} of the filesystem is not among the files")
        f, base, end = dev
        if phys < 0 or n < 0 or phys + n > max(0, end - base):
            raise _Bad(f"read of {n} bytes at {phys:#x} is outside the image")
        f.seek(base + phys)
        data = f.read(n)
        if len(data) != n:
            raise _Bad("short read")
        return data

    # -- chunk map
    def _add_chunk(self, logical: int, raw: bytes) -> None:
        if len(raw) < 48 + 32:
            raise _Bad("short chunk item")
        length, _owner, slen, ctype = struct.unpack_from("<QQQQ", raw, 0)
        nstripes, sub = struct.unpack_from("<HH", raw, 44)
        if nstripes == 0 or 48 + 32 * nstripes > len(raw) or length == 0:
            raise _Bad("bad chunk item")
        stripes = [struct.unpack_from("<QQ", raw, 48 + 32 * i) for i in range(nstripes)]
        self.chunks.append((logical, length, ctype, stripes, slen, sub))

    def _bootstrap_chunks(self) -> None:
        arr = self.sb[0x32B: 0x32B + self.sys_chunk_size]
        pos = 0
        while pos + 17 + 48 <= len(arr):
            oid, typ, off = _key(arr, pos)
            pos += 17
            if typ != CHUNK_ITEM:
                raise _Bad("unexpected item in the system chunk array")
            nstripes = struct.unpack_from("<H", arr, pos + 44)[0]
            size = 48 + 32 * nstripes
            if pos + size > len(arr):
                raise _Bad("truncated system chunk")
            self._add_chunk(off, arr[pos:pos + size])
            pos += size
        if not self.chunks:
            raise _Bad("no system chunks")
        self.chunks.sort()
        self._starts = [c[0] for c in self.chunks]

    def load_chunk_tree(self) -> None:
        for key, raw in self.search(self.chunk_root, self.chunk_root_level,
                                    (FIRST_CHUNK_TREE_OBJECTID, CHUNK_ITEM, 0),
                                    (FIRST_CHUNK_TREE_OBJECTID, CHUNK_ITEM, MAX_KEY)):
            try:
                self._add_chunk(key[2], raw)
            except _Bad:
                continue
        seen = {}
        for c in self.chunks:
            seen[c[0]] = c
        self.chunks = sorted(seen.values())
        self._starts = [c[0] for c in self.chunks]

    def _segment(self, logical: int, n: int) -> tuple[int, list[tuple[int, int]], tuple | None]:
        """(bytes of the next run, the copies of it as [(devid, physical offset)], RAID5/6 geometry or None)."""
        i = bisect_right(self._starts, logical) - 1
        if i < 0:
            raise _Bad(f"logical address {logical:#x} is not mapped")
        start, length, ctype, stripes, slen, sub = self.chunks[i]
        if logical >= start + length:
            raise _Bad(f"logical address {logical:#x} is not mapped")
        off = logical - start
        room = length - off
        if not ctype & STRIPED:  # single, DUP, RAID1, RAID1C3, RAID1C4: every stripe is a full copy
            return min(n, room), [(d, p + off) for d, p in stripes], None
        ns = len(stripes)
        if slen == 0 or slen > 1 << 30:
            raise _Bad("bad stripe length")
        snr, so = divmod(off, slen)
        k = min(n, room, slen - so)
        if ctype & PROFILE_RAID0:
            row, idx = divmod(snr, ns)
            d, p = stripes[idx]
            return k, [(d, p + row * slen + so)], None
        if ctype & PROFILE_RAID10:
            sub = sub or 2
            factor = ns // sub
            if factor == 0:
                raise _Bad("bad RAID10 chunk")
            row, col = divmod(snr, factor)
            return k, [(stripes[col * sub + j][0], stripes[col * sub + j][1] + row * slen + so)
                       for j in range(sub)], None
        parity = 1 if ctype & PROFILE_RAID5 else 2
        ndata = ns - parity
        if ndata < 1:
            raise _Bad("bad RAID5/6 chunk")
        row, di = divmod(snr, ndata)
        d, p = stripes[(di + row) % ns]
        return k, [(d, p + row * slen + so)], (stripes, row, di, parity, slen, so)

    def _rebuild56(self, geo: tuple, k: int) -> bytes:
        """One data column of a RAID5/6 stripe row from the surviving columns (the file of its device is missing)."""
        stripes, row, di, parity, slen, so = geo
        ns = len(stripes)
        ndata = ns - parity
        cols: list[bytes | None] = []
        for j in range(ns):  # data columns, then P, then Q
            d, p = stripes[(j + row) % ns]
            cols.append(self._try_pread(d, p + row * slen + so, k))
        from . import fs8_raidz  # RAID5/6 use the Linux P/Q syndromes, the same arithmetic as RAID-Z
        # Linux weights data column j by 2^j; fs8_raidz weights column j by 2^(n-1-j), so feed the data reversed.
        fixed = fs8_raidz.rebuild(cols[ndata:] + cols[:ndata][::-1], parity, [k] * ns)
        if fixed is None:
            raise _Unsupported(f"RAID{4 + parity}: more devices are missing than the parity can rebuild")
        return fixed[ndata - 1 - di]

    def _try_pread(self, devid: int, phys: int, n: int) -> bytes | None:
        try:
            return self.pread(phys, n, devid)
        except (_Unsupported, _Bad):
            return None

    def read_logical(self, logical: int, n: int) -> bytes:
        out = []
        while n > 0:
            k, copies, geo = self._segment(logical, n)
            err: Exception | None = None
            piece = None
            for devid, phys in copies:
                try:
                    piece = self.pread(phys, k, devid)
                    break
                except (_Unsupported, _Bad) as ex:
                    err = err or ex
            if piece is None:
                if geo is not None:
                    piece = self._rebuild56(geo, k)
                else:
                    raise err or _Bad("no copy")
            out.append(piece)
            logical += k
            n -= k
        return b"".join(out)

    # -- trees
    def node(self, addr: int, level: int) -> _Node:
        nd = self._cache.get(addr)
        if nd is not None and nd.level == level:
            return nd
        buf = self.read_logical(addr, self.nodesize)
        bytenr, = struct.unpack_from("<Q", buf, 48)
        nritems = struct.unpack_from("<I", buf, 96)[0]
        lvl = buf[100]
        if bytenr != addr:
            raise _Bad(f"tree block at {addr:#x} claims address {bytenr:#x}")
        if lvl != level:
            raise _Bad(f"tree block at {addr:#x} is level {lvl}, expected {level}")
        if level == 0:
            if HDR + nritems * ITEM > len(buf):
                raise _Bad("leaf item count out of range")
            keys, items = [], []
            for i in range(nritems):
                p = HDR + i * ITEM
                keys.append(_key(buf, p))
                off, size = struct.unpack_from("<II", buf, p + 17)
                if HDR + off + size > len(buf) or HDR + off < HDR + nritems * ITEM:
                    raise _Bad("leaf item out of range")
                items.append((off, size))
            nd = _Node(0, keys, [], items, buf)
        else:
            if HDR + nritems * KPTR > len(buf) or nritems == 0:
                raise _Bad("node pointer count out of range")
            keys, ptrs = [], []
            for i in range(nritems):
                p = HDR + i * KPTR
                keys.append(_key(buf, p))
                ptrs.append(struct.unpack_from("<Q", buf, p + 17)[0])
            nd = _Node(level, keys, ptrs, [], buf)
        if len(self._cache) >= NODE_CACHE:
            self._cache.clear()
        self._cache[addr] = nd
        return nd

    def search(self, addr: int, level: int, lo: tuple, hi: tuple) -> Iterator[tuple[tuple, bytes]]:
        """Items with lo <= key <= hi from the tree whose root block is ``addr``, in key order."""
        if level >= MAX_LEVEL:
            raise _Bad("tree too deep")
        nd = self.node(addr, level)
        if level == 0:
            i = bisect_right(nd.keys, lo) - 1
            if i < 0 or nd.keys[i] != lo:
                i += 1
            while i < len(nd.keys) and nd.keys[i] <= hi:
                off, size = nd.items[i]
                yield nd.keys[i], nd.buf[HDR + off: HDR + off + size]
                i += 1
            return
        i = max(bisect_right(nd.keys, lo) - 1, 0)
        while i < len(nd.keys) and nd.keys[i] <= hi:
            yield from self.search(nd.ptrs[i], level - 1, lo, hi)
            i += 1

    def first(self, root: tuple[int, int], lo: tuple, hi: tuple | None = None) -> tuple[tuple, bytes] | None:
        for it in self.search(root[0], root[1], lo, hi or lo):
            return it
        return None

    def tree_root(self, objectid: int) -> tuple[int, int, int]:
        """(root block address, level, root directory inode) of a subvolume tree from the root tree's ROOT_ITEM
        (the newest one)."""
        last = None
        for _k, raw in self.search(self.root_addr, self.root_level, (objectid, ROOT_ITEM, 0),
                                   (objectid, ROOT_ITEM, MAX_KEY)):
            last = raw
        if last is None or len(last) < 239:
            raise _Bad(f"no root item for tree {objectid}")
        bytenr = struct.unpack_from("<Q", last, 176)[0]
        rootdir = struct.unpack_from("<Q", last, 168)[0] or FIRST_FREE_OBJECTID
        return bytenr, last[238], rootdir

    def default_subvol(self) -> int:
        try:
            for _k, raw in self.search(self.root_addr, self.root_level, (self.root_dir_objectid or 6, DIR_ITEM, 0),
                                       (self.root_dir_objectid or 6, DIR_ITEM, MAX_KEY)):
                for _loc, _typ, name in _dir_entries(raw):
                    if name == b"default":
                        return _loc[0]
        except (_Bad, _Unsupported):
            pass
        return FS_TREE_OBJECTID


def _dir_entries(raw: bytes) -> Iterator[tuple[tuple, int, bytes]]:
    pos = 0
    n = 0
    while pos + 30 <= len(raw) and n < 4096:
        loc = _key(raw, pos)
        data_len, name_len, ftype = struct.unpack_from("<HHB", raw, pos + 25)
        if pos + 30 + name_len + data_len > len(raw):
            return
        yield loc, ftype, raw[pos + 30: pos + 30 + name_len]
        pos += 30 + name_len + data_len
        n += 1


def _decode(b: bytes) -> str:
    return b.decode("utf-8", "surrogateescape")


# ---------------------------------------------------------------------------------------- extents

def _lzo_segments(data: bytes, ram: int, sector: int) -> bytes:
    if _LZO is None:
        raise _Unsupported("lzallright is not installed")
    if len(data) < 4:
        raise _Bad("short lzo extent")
    total = struct.unpack_from("<I", data, 0)[0]
    pos, out, got = 4, [], 0
    total = min(total, len(data))
    while pos < total and got < ram:
        if sector - (pos % sector) < 4:
            pos += sector - (pos % sector)
            continue
        if pos + 4 > len(data):
            raise _Bad("truncated lzo segment header")
        seg = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        if seg == 0 or pos + seg > len(data):
            raise _Bad("bad lzo segment length")
        try:
            piece = _LZO().decompress(data[pos:pos + seg], output_size_hint=sector)
        except Exception as ex:  # noqa: BLE001 - lzallright raises its own exception types
            raise _Bad(f"lzo: {ex}") from ex
        out.append(piece[:sector])
        got += len(out[-1])
        pos += seg
    return b"".join(out)[:ram]


def _decompress(kind: int, data: bytes, ram: int, sector: int) -> bytes:
    if ram > MAX_EXTENT_RAM:
        raise _Bad(f"extent of {ram} bytes is larger than btrfs allows")
    if kind == COMP_ZLIB:
        try:
            d = zlib.decompressobj()
            return d.decompress(data, ram)
        except zlib.error as ex:
            raise _Bad(f"zlib: {ex}") from ex
    if kind == COMP_LZO:
        return _lzo_segments(data, ram, sector)
    if kind == COMP_ZSTD:
        if _zstd is None:
            raise _Unsupported("zstd extents need the zstandard module")
        try:
            import io
            rd = _zstd.ZstdDecompressor().stream_reader(io.BytesIO(data))
            return rd.read(ram)
        except _zstd.ZstdError as ex:
            raise _Bad(f"zstd: {ex}") from ex
    raise _Unsupported(f"compression type {kind}")


class _Extent:
    __slots__ = ("pos", "inline", "comp", "ram", "disk", "disk_len", "offset", "num")

    def __init__(self, pos, inline, comp, ram, disk=0, disk_len=0, offset=0, num=0):
        self.pos, self.inline, self.comp, self.ram = pos, inline, comp, ram
        self.disk, self.disk_len, self.offset, self.num = disk, disk_len, offset, num


class _Tree:
    """One subvolume's tree, with its inode, directory and extent queries."""

    def __init__(self, fs: _Btrfs, tid: int):
        self.fs, self.tid = fs, tid
        bytenr, level, self.rootdir = fs.tree_root(tid)
        self.root = (bytenr, level)

    def inode(self, ino: int) -> dict[str, Any]:
        it = self.fs.first(self.root, (ino, INODE_ITEM, 0))
        if it is None or len(it[1]) < 160:
            raise _Bad(f"inode {ino} not found")
        raw = it[1]
        size = struct.unpack_from("<Q", raw, 16)[0]
        mode = struct.unpack_from("<I", raw, 52)[0]
        mtime = struct.unpack_from("<q", raw, 136)[0]
        return {"size": size, "mode": mode, "mtime": mtime}

    def dir_children(self, ino: int) -> list[tuple[tuple, bytes]]:
        out = []
        for kind in (DIR_INDEX, DIR_ITEM):
            for _k, raw in self.fs.search(self.root[0], self.root[1], (ino, kind, 0), (ino, kind, MAX_KEY)):
                for loc, _t, name in _dir_entries(raw):
                    out.append((loc, name))
                    if len(out) > MAX_DIR_ITEMS:
                        raise _Bad("directory too large")
            if out:
                break
        return out

    def extents(self, ino: int) -> list[_Extent]:
        out: list[_Extent] = []
        for key, raw in self.fs.search(self.root[0], self.root[1], (ino, EXTENT_DATA, 0), (ino, EXTENT_DATA, MAX_KEY)):
            if len(raw) < 21:
                raise _Bad("short extent item")
            ram, comp, enc, _oe, typ = struct.unpack_from("<QBBHB", raw, 8)
            if enc:
                raise _Unsupported("encrypted extent")
            if typ == 0:
                out.append(_Extent(key[2], raw[21:], comp, ram))
            elif typ in (1, 2):
                if len(raw) < 53:
                    raise _Bad("short regular extent item")
                disk, dlen, off, num = struct.unpack_from("<QQQQ", raw, 21)
                out.append(_Extent(key[2], None, comp if typ == 1 else COMP_NONE, ram,
                                   disk if typ == 1 else 0, dlen, off, num))
            else:
                raise _Bad(f"unknown extent type {typ}")
            if len(out) > MAX_FILE_EXTENTS:
                raise _Bad("file has too many extents")
        return out


def _check_decodable(exts: list[_Extent]) -> None:
    for e in exts:
        if e.comp not in COMP_NAMES:
            raise _Unsupported(f"compression type {e.comp}")
        if e.comp == COMP_ZSTD and _zstd is None:
            raise _Unsupported("zstd extents (the zstandard module is not installed)")
        if e.comp == COMP_LZO and _LZO is None:
            raise _Unsupported("lzo extents (lzallright is not installed)")


def _extent_bytes(fs: _Btrfs, e: _Extent) -> Iterator[bytes]:
    """The file bytes of one extent (``num`` of them for a regular extent)."""
    if e.inline is not None:
        data = e.inline if e.comp == COMP_NONE else _decompress(e.comp, e.inline, e.ram, fs.sectorsize)
        yield data
        return
    if e.disk == 0:
        left = e.num
        while left > 0:
            k = min(left, READ_PIECE)
            yield bytes(k)
            left -= k
        return
    if e.comp == COMP_NONE:
        pos, left = e.disk + e.offset, e.num
        while left > 0:
            k = min(left, READ_PIECE)
            yield fs.read_logical(pos, k)
            pos += k
            left -= k
        return
    if e.disk_len > MAX_EXTENT_RAM:
        raise _Bad("compressed extent too large")
    raw = fs.read_logical(e.disk, e.disk_len)
    data = _decompress(e.comp, raw, e.ram, fs.sectorsize)
    piece = data[e.offset: e.offset + e.num]
    if len(piece) < e.num:
        piece += bytes(e.num - len(piece))
    yield piece


def _file_chunks(fs: _Btrfs, exts: list[_Extent], size: int, ctx: ExtractContext, name: str) -> Iterator[bytes]:
    pos = 0
    try:
        for e in exts:
            if pos >= size:
                return
            if e.pos > pos:  # a hole
                gap = min(e.pos, size) - pos
                while gap > 0:
                    k = min(gap, READ_PIECE)
                    yield bytes(k)
                    gap -= k
                    pos += k
                if pos >= size:
                    return
            skip = pos - e.pos  # overlap with what was already written
            for chunk in _extent_bytes(fs, e):
                if skip > 0:
                    if skip >= len(chunk):
                        skip -= len(chunk)
                        continue
                    chunk = chunk[skip:]
                    skip = 0
                yield chunk
                pos += len(chunk)
                if pos >= size:
                    return
    except (_Bad, _Unsupported) as ex:
        ctx.warn(f"{name}: data truncated: {ex}")


# ---------------------------------------------------------------------------------------- walk

def _emit(ctx: ExtractContext, fs: _Btrfs) -> int:
    default = fs.default_subvol()
    top = _Tree(fs, FS_TREE_OBJECTID)
    seen_trees = {FS_TREE_OBJECTID}
    trees: dict[int, _Tree] = {FS_TREE_OBJECTID: top}
    stack: list[tuple[int, int, str, int]] = [(FS_TREE_OBJECTID, top.rootdir, "", 0)]
    seen_dirs: set[tuple[int, int]] = set()
    subvols = 0
    while stack:
        ctx.check()
        tid, ino, rel, depth = stack.pop()
        if depth > MAX_DEPTH:
            ctx.warn(f"directory nesting too deep at {rel}")
            continue
        tree = trees[tid]
        try:
            node = tree.inode(ino)
        except _Bad as ex:
            ctx.warn(f"{rel or '/'}: {ex}")
            continue
        mode = node["mode"]
        kind = stat.S_IFMT(mode)
        meta = {"mtime": node["mtime"]}
        if kind == stat.S_IFDIR:
            if (tid, ino) in seen_dirs:
                ctx.warn(f"directory loop at inode {ino} ({rel or '/'})")
                continue
            seen_dirs.add((tid, ino))
            if rel:
                ctx.add_dir(rel, mode=mode & 0o7777)
            try:
                kids = tree.dir_children(ino)
            except (_Bad, _Unsupported) as ex:
                ctx.warn(f"directory {rel or '/'}: {ex}")
                continue
            children = []
            for loc, name in kids:
                if b"/" in name or b"\0" in name or name in (b".", b"..") or not name:
                    continue
                nm = _decode(name)
                path = f"{rel}/{nm}" if rel else nm
                if loc[1] == ROOT_ITEM:  # a subvolume or snapshot
                    sub = loc[0]
                    if sub in seen_trees:
                        ctx.warn(f"subvolume {sub} is reachable twice; {path} not descended")
                        continue
                    if subvols >= MAX_SUBVOLS:
                        ctx.warn("too many subvolumes; the rest are not listed")
                        continue
                    try:
                        trees[sub] = _Tree(fs, sub)
                    except (_Bad, _Unsupported) as ex:
                        ctx.warn(f"subvolume {path}: {ex}")
                        ctx.add_other(path, "unreadable-subvolume")
                        continue
                    seen_trees.add(sub)
                    subvols += 1
                    children.append((sub, trees[sub].rootdir, path, depth + 1))
                elif loc[1] == INODE_ITEM:
                    children.append((tid, loc[0], path, depth + 1))
            stack.extend(reversed(children))
            continue
        if not rel:
            continue
        if kind == stat.S_IFLNK:
            try:
                exts = tree.extents(ino)
                _check_decodable(exts)
                tgt = b"".join(_file_chunks(fs, exts, min(node["size"], MAX_SYMLINK), ctx, rel))
            except (_Bad, _Unsupported) as ex:
                ctx.warn(f"symlink {rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode & 0o7777)
                continue
            ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode & 0o7777, meta=meta)
        elif kind == stat.S_IFREG:
            try:
                exts = tree.extents(ino)
                _check_decodable(exts)
            except _Unsupported as ex:
                ctx.warn(f"{rel}: not extracted: {ex}")
                ctx.add_other(rel, "unsupported-compression" if "zstd" in str(ex) or "lzo" in str(ex)
                              else "unsupported", mode=mode & 0o7777)
                continue
            except _Bad as ex:
                ctx.warn(f"{rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode & 0o7777)
                continue
            _fsio.add_stream(ctx, rel, node["size"], _file_chunks(fs, exts, node["size"], ctx, rel),
                             mode=mode & 0o7777, meta=meta)
        else:
            what = {stat.S_IFCHR: "device", stat.S_IFBLK: "device", stat.S_IFIFO: "fifo",
                    stat.S_IFSOCK: "socket"}.get(kind, "unknown")
            ctx.add_other(rel, what, mode=mode & 0o7777)
    return default


class Btrfs(Handler):
    name = "btrfs"
    fmt = "btrfs"
    magics = [(SB_OFF + MAGIC_OFF, MAGIC)]
    is_filesystem = True
    priority = 52

    def probe(self, f, offset, size):
        sb = read_at(f, offset + SB_OFF, 0x130)
        if len(sb) < 0x130 or sb[MAGIC_OFF:MAGIC_OFF + 8] != MAGIC:
            return None
        if struct.unpack_from("<Q", sb, 48)[0] != SB_OFF:
            return None
        ss, ns = struct.unpack_from("<II", sb, 144)
        total = struct.unpack_from("<Q", sb, 112)[0]
        if not (512 <= ss <= 65536) or ss & (ss - 1) or not (4096 <= ns <= 65536) or ns & (ns - 1) or ns < ss:
            return None
        if total == 0:
            return None
        length = total if total <= size - offset else None
        return self.match(offset, length, num_devices=struct.unpack_from("<Q", sb, 136)[0])

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            try:
                fs = _Btrfs(f, offset, end)
            except _Unsupported as ex:
                ctx.add_other("btrfs-volume", "btrfs-unsupported")
                ctx.warn(f"btrfs: not read: {ex}")
                return
            except (_Bad, struct.error) as ex:
                raise NotThisFormat(str(ex)) from ex
            if fs.num_devices > 1:
                self._meta(ctx, fs)
                ctx.add_other("btrfs-volume", "btrfs-multi-device")
                ctx.warn(f"btrfs: this is one device of a {fs.num_devices}-device filesystem (multi-device); "
                         f"it is read only when its sibling devices are present as files of the same directory")
                return
            read_volume(ctx, fs)

    @staticmethod
    def _meta(ctx: ExtractContext, fs: _Btrfs) -> None:
        ctx.meta.update({"label": fs.label, "uuid": fs.fsid.hex(), "generation": fs.generation,
                         "node_size": fs.nodesize, "sector_size": fs.sectorsize,
                         "devices": fs.num_devices, "checksum": CSUM_NAMES.get(fs.csum_type, str(fs.csum_type))})


def read_volume(ctx: ExtractContext, fs: _Btrfs) -> None:
    """Walk an opened filesystem (one device or a whole set) into ``ctx``."""
    Btrfs._meta(ctx, fs)
    if any(c[2] & STRIPED for c in fs.chunks):  # mapped from the kernel's layout rules, no kernel-written image checked yet
        ctx.warn("btrfs: RAID0/10/5/6 chunk mapping has not been checked against a kernel-written volume; verify the files")
    try:
        default = _emit(ctx, fs)
        ctx.meta["default_subvolume"] = default
    except (_Bad, _Unsupported, OSError, struct.error) as ex:
        if not ctx.entries:
            if isinstance(ex, _Unsupported):
                ctx.add_other("btrfs-volume", "btrfs-unsupported")
                ctx.warn(f"btrfs: not read: {ex}")
                return
            raise NotThisFormat(f"btrfs: {ex}") from ex
        ctx.warn(f"btrfs tree truncated: {ex}")


HANDLERS = [Btrfs]
