"""bcachefs volume: the file-system B-trees as tables, snapshot visibility, inode decoding and file data.

Layout from the Linux 6.8 sources (``inode_format.h``, ``dirent_format.h``, ``xattr_format.h``, ``extents_format.h``,
``reflink_format.h``, ``subvolume_format.h``, ``snapshot_format.h``, ``varint.c``, ``compress.c``): read to learn the
layout, nothing is copied. Not a handler (no ``HANDLERS``); ``fs7_bcachefs.py`` is the handler.

Every key carries a snapshot id. A subvolume names the snapshot it lives in; a key is visible there when its snapshot
is that one or an ancestor of it, the nearest one wins, and a deletion marker at a nearer snapshot hides the key of a
farther one. File data is a set of extent keys (position = end sector, ``size`` sectors long) painted over each other
in snapshot-distance then write order; an extent is a pointer with an optional checksum / compression entry, an inline
value, a reservation (zeros) or a reflink to the ``reflink`` B-tree.
"""

from __future__ import annotations

import bisect
import struct
import zlib
from collections import defaultdict, namedtuple
from typing import Iterator

from . import fs7_bcachefs_btree as B
from .fs7_bcachefs_btree import Bad, Closed, Key

try:  # optional
    import zstandard as _zstd
except ImportError:  # pragma: no cover - depends on the environment
    _zstd = None

MAX_KEYS = 3_000_000
DEAD = (B.KT_DELETED, B.KT_WHITEOUT, B.KT_HASH_WHITEOUT)
CRC_BYTES = {B.CSUM_CRC32C_NZ: 4, B.CSUM_CRC32C: 4, B.CSUM_CRC64_NZ: 8, B.CSUM_CRC64: 8, B.CSUM_XXHASH: 8}

Inode = namedtuple("Inode", "mode size uid gid nlink rdev subvol")

_FIELDS_V3 = ("atime", "ctime", "mtime", "otime", "uid", "gid", "nlink", "generation", "dev", "data_checksum",
              "compression", "project", "background_compression", "data_replicas", "promote_target",
              "foreground_target", "background_target", "erasure_code", "fields_set", "dir", "dir_offset", "subvol",
              "parent_subvol", "nocow")
_WIDE = {"atime", "ctime", "mtime", "otime"}  # 96-bit fields: two varints


def varint(buf: bytes, p: int) -> tuple[int, int]:
    """(value, bytes used) of the file system's variable-length integer at ``p``."""
    if p >= len(buf):
        raise Bad("varint past the end")
    b = buf[p]
    n = ((~b & (b + 1)).bit_length())  # trailing one bits + 1
    if p + n > len(buf):
        raise Bad("varint cut")
    if n < 9:
        return (int.from_bytes(buf[p:p + n], "little") >> n) & ((1 << (7 * n)) - 1), n
    return int.from_bytes(buf[p + 1:p + 9], "little"), 9


def parse_inode(k: Key) -> Inode:
    if k.type != B.KT_INODE_V3 or len(k.val) < 48:
        raise Closed(f"inode record of type {k.type} (only inode_v3 is read)")
    flags = struct.unpack_from("<Q", k.val, 16)[0]
    mode = (flags >> 36) & 0xFFFF
    size = struct.unpack_from("<Q", k.val, 32)[0]
    start, nr = ((flags >> 31) & 0x1F) * 8, (flags >> 24) & 0x7F
    p, vals = start, {}
    for i, name in enumerate(_FIELDS_V3):
        if i >= nr:
            break
        v, n = varint(k.val, p)
        p += n
        if name in _WIDE:
            _hi, n = varint(k.val, p)
            p += n
        vals[name] = v
    return Inode(mode, size, vals.get("uid", 0), vals.get("gid", 0), vals.get("nlink", 0), vals.get("dev", 0),
                 vals.get("subvol", 0))


def lz4_partial(src: bytes, out_size: int) -> bytes:
    """LZ4 block decode that stops once ``out_size`` bytes exist (the stream is followed by sector padding)."""
    out, ip, n = bytearray(), 0, len(src)
    while len(out) < out_size:
        if ip >= n:
            raise Bad("lz4 stream cut")
        token = src[ip]
        ip += 1
        lit = token >> 4
        if lit == 15:
            while True:
                if ip >= n:
                    raise Bad("lz4 literal length cut")
                b = src[ip]
                ip += 1
                lit += b
                if b != 255:
                    break
        if ip + lit > n or len(out) + lit > out_size:
            raise Bad("lz4 literals out of range")
        out += src[ip:ip + lit]
        ip += lit
        if len(out) >= out_size:
            break
        if ip + 2 > n:
            raise Bad("lz4 distance cut")
        dist = src[ip] | (src[ip + 1] << 8)
        ip += 2
        mlen = token & 15
        if mlen == 15:
            while True:
                if ip >= n:
                    raise Bad("lz4 match length cut")
                b = src[ip]
                ip += 1
                mlen += b
                if b != 255:
                    break
        mlen += 4
        if dist == 0 or dist > len(out) or len(out) + mlen > out_size:
            raise Bad("lz4 match out of range")
        start = len(out) - dist
        if dist >= mlen:
            out += out[start:start + mlen]
        else:
            for i in range(mlen):
                out.append(out[start + i])
    return bytes(out)


def decompress(kind: int, raw: bytes, out_size: int) -> bytes:
    if kind in (1, 3):
        out = lz4_partial(raw, out_size)
    elif kind == 2:
        d = zlib.decompressobj(-15)
        out = d.decompress(raw, out_size)
        if not d.eof and len(out) < out_size:
            raise Bad("deflate stream cut")
    elif kind == 4:
        if _zstd is None:
            raise Closed("zstd-compressed extent (the zstandard module is not installed)")
        n = struct.unpack_from("<I", raw, 0)[0]
        if n > len(raw) - 4:
            raise Bad("zstd length out of range")
        try:
            out = _zstd.ZstdDecompressor().decompress(raw[4:4 + n], max_output_size=out_size)
        except _zstd.ZstdError as ex:
            raise Bad(f"zstd: {ex}") from ex
    else:
        raise Closed(f"compression type {kind}")
    if len(out) != out_size:
        raise Bad("decompressed size differs from the extent's")
    return out


class Vol:
    """The tables of one volume's file-system B-trees, plus access to the data they point to."""

    BTREES = (B.BT_SNAPSHOTS, B.BT_SUBVOLUMES, B.BT_INODES, B.BT_DIRENTS, B.BT_XATTRS, B.BT_EXTENTS, B.BT_REFLINK)

    def __init__(self, tree: B.Tree, roots: dict[int, tuple[Key, int]], ctx, extra: dict[int, list[Key]] | None = None):
        self.tree, self.ctx, self.extra = tree, ctx, extra or {}
        self.dev = tree.sb["dev_idx"]
        self.inodes: dict[int, list[Key]] = defaultdict(list)
        self.dirents: dict[int, dict[int, list[Key]]] = defaultdict(lambda: defaultdict(list))
        self.xattrs: dict[int, dict[int, list[Key]]] = defaultdict(lambda: defaultdict(list))
        self.extents: dict[int, list[Key]] = defaultdict(list)
        self.subvols: dict[int, tuple[int, int]] = {}
        self.parent: dict[int, int] = {}
        self.reflink: list[Key] = []
        self._rl_layout: tuple[list[int], list[int], list[Key]] | None = None
        self._unit: tuple[tuple, bytes] | None = None
        self._chains: dict[int, dict[int, int]] = {}
        self._load(roots)

    # ------------------------------------------------------------------ loading
    def _load(self, roots: dict[int, tuple[Key, int]]) -> None:
        n = 0
        for bid in self.BTREES:
            leaves = ()
            if bid in roots:
                root, level = roots[bid]
                leaves = self.tree.leaves(root, bid, level, 200_000, self.ctx.check)
            for k in leaves:
                n += 1
                if n > MAX_KEYS:
                    raise Bad("too many keys")
                self._add(bid, k)
            for k in self.extra.get(bid, []):  # journal keys: newer than every key read from a node, in journal order
                n += 1
                if n > MAX_KEYS:
                    raise Bad("too many keys")
                self.tree.seq += 1
                self._add(bid, k._replace(seq=self.tree.seq))

    def _add(self, bid: int, k: Key) -> None:
        if bid == B.BT_SNAPSHOTS:
            if k.type == B.KT_SNAPSHOT and len(k.val) >= 8 and not struct.unpack_from("<I", k.val, 0)[0] & 1:
                self.parent[k.offset] = struct.unpack_from("<I", k.val, 4)[0]
        elif bid == B.BT_SUBVOLUMES:
            if k.type == B.KT_SUBVOLUME and len(k.val) >= 16:
                _fl, snap, ino = struct.unpack_from("<IIQ", k.val, 0)
                self.subvols[k.offset] = (snap, ino)
        elif bid == B.BT_INODES:
            self.inodes[k.offset].append(k)
        elif bid == B.BT_DIRENTS:
            self.dirents[k.inode][k.offset].append(k)
        elif bid == B.BT_XATTRS:
            self.xattrs[k.inode][k.offset].append(k)
        elif bid == B.BT_EXTENTS:
            self.extents[k.inode].append(k)
        elif bid == B.BT_REFLINK:
            self.reflink.append(k)

    # ------------------------------------------------------------------ snapshots
    def rank(self, snap: int) -> dict[int, int]:
        """Snapshot id -> distance from ``snap`` (0 itself) for it and each ancestor."""
        r = self._chains.get(snap)
        if r is None:
            r, s = {}, snap
            while s and s not in r and len(r) < 256:
                r[s] = len(r)
                s = self.parent.get(s, 0)
            self._chains[snap] = r
        return r

    @staticmethod
    def pick(versions: list[Key], rank: dict[int, int]) -> Key | None:
        """The visible version of one logical key (nearest snapshot; None when absent or deleted)."""
        best, best_r = None, 1 << 30
        for v in versions:
            r = rank.get(v.snapshot)
            if r is None:
                continue
            if r < best_r or (r == best_r and best is not None and v.seq > best.seq):
                best, best_r = v, r
        if best is None or best.type in DEAD:
            return None
        return best

    def inode(self, inum: int, rank: dict[int, int]) -> Inode | None:
        k = self.pick(self.inodes.get(inum, []), rank)
        return parse_inode(k) if k is not None else None

    def entries(self, dir_inum: int, rank: dict[int, int]) -> list[tuple[str, Key]]:
        out = []
        for _off, versions in self.dirents.get(dir_inum, {}).items():
            k = self.pick(versions, rank)
            if k is not None and k.type == B.KT_DIRENT and len(k.val) >= 9:
                out.append((k.val[9:].rstrip(b"\0").decode("utf-8", "surrogateescape"), k))
        out.sort(key=lambda t: t[0])
        return out

    def xattr_list(self, inum: int, rank: dict[int, int]) -> list[tuple[str, bytes]]:
        out = []
        for versions in self.xattrs.get(inum, {}).values():
            k = self.pick(versions, rank)
            if k is None or k.type != B.KT_XATTR or len(k.val) < 4:
                continue
            xt, nl, vl = struct.unpack_from("<BBH", k.val, 0)
            name = bytes(k.val[4:4 + nl]).decode("utf-8", "surrogateescape")
            val = bytes(k.val[4 + nl:4 + nl + vl])
            prefix = {0: "user.", 1: "system.posix_acl_access", 2: "system.posix_acl_default", 3: "trusted.",
                      4: "security."}.get(xt)
            if prefix is not None:
                out.append((prefix + name, val))
        return sorted(out)

    # ------------------------------------------------------------------ data
    def layout(self, inum: int, rank: dict[int, int]) -> tuple[list[int], list[int], list[Key]]:
        """Disjoint (start sector, end sector, key) pieces of a file after the newer extents overwrite the older."""
        keys = [k for k in self.extents.get(inum, []) if k.snapshot in rank]
        keys.sort(key=lambda k: (-rank[k.snapshot], k.seq))
        return _paint((k.offset - k.size, k.offset, k) for k in keys)

    def _reflink_layout(self):
        if self._rl_layout is None:
            ks = sorted(self.reflink, key=lambda k: k.seq)
            self._rl_layout = _paint((k.offset - k.size, k.offset, k) for k in ks)
        return self._rl_layout

    def file_chunks(self, inum: int, rank: dict[int, int], size: int, warn) -> Iterator[bytes]:
        """The file's bytes in order, zeros for holes; an extent that cannot be trusted becomes zeros (warned)."""
        starts, ends, objs = self.layout(inum, rank)
        pos = 0  # sector
        total = -(-size // 512)
        for s, e, k in zip(starts, ends, objs):
            if s >= total:
                break
            e = min(e, total)
            if s > pos:
                yield from _zeros((s - pos) * 512)
            try:
                yield self.read_sectors(k, s, e)
            except (Bad, Closed, struct.error) as ex:
                warn(f"bcachefs: extent at sector {s} of inode {inum} not read ({ex}); zeros")
                yield bytes((e - s) * 512)
            pos = e
        if pos < total:
            yield from _zeros((total - pos) * 512)

    def read_sectors(self, k: Key, a: int, b: int, depth: int = 0) -> bytes:
        """Sectors [a, b) of the file covered by key ``k`` (which spans [offset - size, offset))."""
        ks = k.offset - k.size
        if k.type == B.KT_EXTENT:
            return self._extent(k, a, b, ks, 0)
        if k.type == B.KT_REFLINK_V:
            return self._extent(k, a, b, ks, 8)
        if k.type == B.KT_INLINE:
            return _pad(k.val[(a - ks) * 512:(b - ks) * 512], (b - a) * 512)
        if k.type == B.KT_INDIRECT_INLINE:
            return _pad(k.val[8 + (a - ks) * 512:8 + (b - ks) * 512], (b - a) * 512)
        if k.type == B.KT_REFLINK_P:
            if depth:
                raise Bad("reflink to a reflink")
            idx = struct.unpack_from("<Q", k.val, 0)[0] + (a - ks)
            return self._reflinked(idx, idx + (b - a))
        return bytes((b - a) * 512)  # reservation, deleted: zeros

    def _reflinked(self, a: int, b: int) -> bytes:
        starts, ends, objs = self._reflink_layout()
        out, pos = [], a
        i = bisect.bisect_right(ends, a)
        while pos < b:
            if i >= len(starts) or starts[i] >= b:
                raise Bad("reflink target missing")
            s, e, k = starts[i], ends[i], objs[i]
            if s > pos:
                raise Bad("reflink target has a gap")
            hi = min(e, b)
            out.append(self.read_sectors(k, pos, hi, 1))
            pos = hi
            i += 1
        return b"".join(out)

    def _extent(self, k: Key, a: int, b: int, ks: int, voff: int) -> bytes:
        ents = [(c, p) for c, p in B.parse_entries(k.val[voff:]) if p.dev == self.dev and not p.cached]
        if not ents:
            raise Bad("extent has no pointer on this device")
        crc, ptr = ents[0]
        if ptr.unwritten:
            return bytes((b - a) * 512)
        if crc is None:
            return self.tree.read(ptr.offset + (a - ks), (b - a) * 512)
        unit = self._decode(crc, ptr)
        o = (crc.offset + (a - ks)) * 512
        piece = unit[o:o + (b - a) * 512]
        if len(piece) != (b - a) * 512:
            raise Bad("extent shorter than its key")
        return piece

    def _decode(self, crc: B.Crc, ptr: B.Ptr) -> bytes:
        ident = (ptr.offset, crc.compressed, crc.uncompressed, crc.compression, crc.csum_type)
        if self._unit is not None and self._unit[0] == ident:
            return self._unit[1]
        raw = self.tree.read(ptr.offset, crc.compressed * 512)
        if crc.csum_type != B.CSUM_NONE:
            n = CRC_BYTES.get(crc.csum_type)
            if n is None:
                raise Closed("encrypted extent")
            if (B.checksum(crc.csum_type, raw) ^ crc.csum_lo) & ((1 << (8 * n)) - 1):
                raise Bad("extent checksum mismatch")
        if crc.compression in (0, 5):
            unit = raw
            if len(unit) != crc.uncompressed * 512:
                raise Bad("uncompressed extent size differs")
        else:
            unit = decompress(crc.compression, raw, crc.uncompressed * 512)
        self._unit = (ident, unit)
        return unit


def _zeros(n: int) -> Iterator[bytes]:
    while n > 0:
        k = min(n, 1 << 20)
        yield bytes(k)
        n -= k


def _pad(b: bytes, n: int) -> bytes:
    return b + bytes(n - len(b)) if len(b) < n else b[:n]


def _paint(pieces) -> tuple[list[int], list[int], list[Key]]:
    """Apply (start, end, key) pieces in order, each overwriting what lies under it."""
    starts: list[int] = []
    ends: list[int] = []
    objs: list[Key] = []
    for s, e, k in pieces:
        if e <= s:
            continue
        i = bisect.bisect_right(ends, s)
        j = bisect.bisect_left(starts, e)
        if i >= j:
            starts.insert(i, s)
            ends.insert(i, e)
            objs.insert(i, k)
            continue
        new = []
        if starts[i] < s:
            new.append((starts[i], s, objs[i]))
        new.append((s, e, k))
        if ends[j - 1] > e:
            new.append((e, ends[j - 1], objs[j - 1]))
        starts[i:j] = [x[0] for x in new]
        ends[i:j] = [x[1] for x in new]
        objs[i:j] = [x[2] for x in new]
    return starts, ends, objs
