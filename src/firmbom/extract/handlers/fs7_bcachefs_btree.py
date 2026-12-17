"""bcachefs on-disk structures: superblock, checksums, B-tree nodes and packed keys (read side only).

Layout from the Linux 6.8 sources of the file system (``fs/bcachefs/bcachefs_format.h``, ``bkey.c``, ``btree_io.c``,
``checksum.c``, ``extents_format.h``): read to learn the layout, nothing is copied. Not a handler (no ``HANDLERS``);
``fs7_bcachefs.py`` is the handler.

* A superblock (sector 8, ``struct bch_sb``) holds the options, the member table and, after a clean shutdown, a
  ``clean`` section whose ``btree_root`` entries give each B-tree's root key (a ``btree_ptr_v2``).
* A B-tree node is a ``btree_node`` header followed by one or more ``bset`` logs, each with its own checksum; keys are
  stored packed (fields with node-local bit widths and offsets) or in the full 40-byte form.
* Checksums: crc32c, crc64 and xxhash64, the first 8 bytes of the 16-byte ``bch_csum``; encryption is not read.
"""

from __future__ import annotations

import struct
from collections import namedtuple
from typing import Iterator

from ..base import read_at
from .fs_util import crc32c as _crc32c_std

SB_SECTOR = 8
SB_FIXED = 752           # offset of the first superblock field
BSET_MAGIC = 0x90135C78B99E07F5
BTREE_NODE_HDR = 136      # struct btree_node up to its bset
BKEY_FULL_U64S = 5

BT_EXTENTS, BT_INODES, BT_DIRENTS, BT_XATTRS, BT_REFLINK, BT_SUBVOLUMES, BT_SNAPSHOTS = 0, 1, 2, 3, 7, 8, 9

KT_DELETED, KT_WHITEOUT, KT_BTREE_PTR, KT_EXTENT, KT_RESERVATION, KT_INODE, KT_DIRENT, KT_XATTR = 0, 1, 5, 6, 7, 8, 10, 11
KT_REFLINK_P, KT_REFLINK_V, KT_INLINE, KT_BTREE_PTR_V2, KT_INDIRECT_INLINE = 15, 16, 17, 18, 19
KT_SUBVOLUME, KT_SNAPSHOT, KT_INODE_V2, KT_INODE_V3, KT_HASH_WHITEOUT = 21, 22, 23, 29, 4

CSUM_NONE, CSUM_CRC32C_NZ, CSUM_CRC64_NZ, CSUM_CHACHA80, CSUM_CHACHA128, CSUM_CRC32C, CSUM_CRC64, CSUM_XXHASH = range(8)

# one decoded key: position, extent size in sectors, key type, the value bytes, and the order it was read in
Key = namedtuple("Key", "inode offset snapshot size type val seq")


class Bad(Exception):
    """A structure fails its checks and cannot be trusted."""


class Closed(Exception):
    """Understood, but not readable by design (the reason is the message)."""


# --------------------------------------------------------------------------- checksums

_C64: list[int] = []
for _i in range(256):
    _c = _i << 56
    for _ in range(8):
        _c = ((_c << 1) ^ 0x42F0E1EBA9EA3693) if _c & (1 << 63) else (_c << 1)
        _c &= (1 << 64) - 1
    _C64.append(_c)

_M64 = (1 << 64) - 1
_P1, _P2, _P3, _P4, _P5 = (0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9, 0x85EBCA77C2B2AE63,
                           0x27D4EB2F165667C5)


def _rotl(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & _M64


def _round(acc: int, inp: int) -> int:
    return (_rotl((acc + inp * _P2) & _M64, 31) * _P1) & _M64


def _merge(acc: int, val: int) -> int:
    return ((acc ^ _round(0, val)) * _P1 + _P4) & _M64


def xxh64(data: bytes, seed: int = 0) -> int:
    """XXH64 of ``data`` (the reference algorithm, seed 0 in bcachefs)."""
    n, p = len(data), 0
    if n >= 32:
        v = [(seed + _P1 + _P2) & _M64, (seed + _P2) & _M64, seed & _M64, (seed - _P1) & _M64]
        while p + 32 <= n:
            w = struct.unpack_from("<4Q", data, p)
            v = [_round(v[i], w[i]) for i in range(4)]
            p += 32
        h = (_rotl(v[0], 1) + _rotl(v[1], 7) + _rotl(v[2], 12) + _rotl(v[3], 18)) & _M64
        for x in v:
            h = _merge(h, x)
    else:
        h = (seed + _P5) & _M64
    h = (h + n) & _M64
    while p + 8 <= n:
        h ^= _round(0, struct.unpack_from("<Q", data, p)[0])
        h = (_rotl(h, 27) * _P1 + _P4) & _M64
        p += 8
    if p + 4 <= n:
        h ^= (struct.unpack_from("<I", data, p)[0] * _P1) & _M64
        h = (_rotl(h, 23) * _P2 + _P3) & _M64
        p += 4
    while p < n:
        h ^= (data[p] * _P5) & _M64
        h = (_rotl(h, 11) * _P1) & _M64
        p += 1
    h ^= h >> 33
    h = (h * _P2) & _M64
    h ^= h >> 29
    h = (h * _P3) & _M64
    return h ^ (h >> 32)


def checksum(kind: int, data: bytes) -> int:
    """The 64-bit low half of ``bch_csum`` for ``data`` under checksum type ``kind``."""
    if kind == CSUM_NONE:
        return 0
    if kind in (CSUM_CRC32C, CSUM_CRC32C_NZ):
        # the kernel's crc32c() is the raw register: "crc32c" starts it at 0 and keeps it as is, "crc32c_nonzero"
        # starts at all ones and inverts the result (the usual CRC-32C)
        if kind == CSUM_CRC32C_NZ:
            return _crc32c_std(data, 0)
        return _crc32c_std(data, 0xFFFFFFFF) ^ 0xFFFFFFFF
    if kind in (CSUM_CRC64, CSUM_CRC64_NZ):
        c = _M64 if kind == CSUM_CRC64_NZ else 0
        for b in data:
            c = _C64[((c >> 56) ^ b) & 0xFF] ^ ((c << 8) & _M64)
        return c ^ (_M64 if kind == CSUM_CRC64_NZ else 0)
    if kind == CSUM_XXHASH:
        return xxh64(data)
    raise Closed(f"checksum type {kind} (encrypted data) is not read")


# --------------------------------------------------------------------------- superblock

def parse_sb(buf: bytes) -> dict:
    """Validate and decode one superblock image (``buf`` from its first byte)."""
    if len(buf) < SB_FIXED or buf[24:40].hex() != "c68573f666ce90a9d96a60cf803df7ef":
        raise Bad("no bcachefs magic")
    u64s = struct.unpack_from("<I", buf, 124)[0]
    total = SB_FIXED + u64s * 8
    if total > len(buf) or u64s > (1 << 20):
        raise Bad("superblock length out of range")
    flags = struct.unpack_from("<7Q", buf, 144)
    csum_type = (flags[0] >> 2) & 0x3F
    if csum_type in (CSUM_CHACHA80, CSUM_CHACHA128):
        raise Closed("encrypted volume")
    if csum_type > CSUM_XXHASH:
        raise Bad("unknown superblock checksum type")
    if csum_type != CSUM_NONE and struct.unpack_from("<Q", buf, 0)[0] != checksum(csum_type, buf[16:total]):
        raise Bad("superblock checksum mismatch")
    block_size, dev_idx, nr_dev = struct.unpack_from("<HBB", buf, 120)
    sb = {
        "version": struct.unpack_from("<H", buf, 16)[0], "version_min": struct.unpack_from("<H", buf, 18)[0],
        "uuid": bytes(buf[40:56]), "label": bytes(buf[72:104]).split(b"\0")[0].decode("utf-8", "replace"),
        "seq": struct.unpack_from("<Q", buf, 112)[0], "block_sectors": block_size, "dev_idx": dev_idx,
        "nr_devices": nr_dev, "flags": flags, "csum_type": csum_type,
        "node_sectors": (flags[0] >> 12) & 0xFFFF, "clean": (flags[0] >> 1) & 1,
        "encryption": (flags[1] >> 10) & 0xF, "big_endian": (flags[0] >> 62) & 1,
        "time_base": struct.unpack_from("<Q", buf, 128)[0], "time_precision": struct.unpack_from("<I", buf, 140)[0],
        "fields": {}, "layout": [], "total": total,
    }
    lay_nr = buf[240 + 18]
    sb["layout"] = [struct.unpack_from("<Q", buf, 240 + 24 + 8 * i)[0] for i in range(min(lay_nr, 61))]
    pos = SB_FIXED
    while pos + 8 <= total:
        n, typ = struct.unpack_from("<II", buf, pos)
        if n == 0 or pos + n * 8 > total:
            raise Bad("superblock field out of range")
        sb["fields"].setdefault(typ, bytes(buf[pos + 8:pos + n * 8]))
        pos += n * 8
    return sb


def find_sb(f, base: int, avail: int) -> dict:
    """The newest valid superblock among the primary (sector 8) and the layout's backup copies."""
    best: dict | None = None
    last: Exception | None = None
    seen = set()
    cand = [SB_SECTOR]
    i = 0
    while i < len(cand):
        sec = cand[i]
        i += 1
        if sec in seen or sec * 512 + 4096 > avail:
            continue
        seen.add(sec)
        head = read_at(f, base + sec * 512, 4096)
        if len(head) < SB_FIXED or head[24:40].hex() != "c68573f666ce90a9d96a60cf803df7ef":
            continue
        u64s = struct.unpack_from("<I", head, 124)[0]
        if u64s > (1 << 20):
            continue
        buf = read_at(f, base + sec * 512, SB_FIXED + u64s * 8)
        try:
            sb = parse_sb(buf)
        except Bad as ex:
            last = ex
            continue
        if best is None or sb["seq"] > best["seq"]:
            best = sb
        cand.extend(s for s in sb["layout"] if s)
    if best is None:
        raise Bad(f"no valid superblock ({last})" if last else "no superblock")
    return best


def clean_roots(sb: dict) -> dict[int, tuple[Key, int]]:
    """B-tree id -> (root key, root level), from the superblock's ``clean`` section (a clean shutdown)."""
    data = sb["fields"].get(6)
    if data is None:
        raise Closed("not shut down cleanly: the B-tree roots are only in the journal")
    pos, roots = 16, {}
    while pos + 8 <= len(data):
        u64s, btree_id, level, typ = struct.unpack_from("<HBBB", data, pos)
        end = pos + 8 + u64s * 8
        if end > len(data):
            raise Bad("clean section entry out of range")
        if typ == 1 and u64s * 8 >= 40:
            h = pos + 8
            ku, kf, kt = data[h], data[h + 1], data[h + 2]
            if (kf & 0x7F) != 1 or ku * 8 > u64s * 8:
                raise Bad("root key is not in the full format")
            roots[btree_id] = (_full_key(data, h, kt, 0), level)
        pos = end
    return roots


def _full_key(buf, pos: int, ktype: int, seq: int) -> Key:
    ku = buf[pos]
    size, snap, off, ino = struct.unpack_from("<IIQQ", buf, pos + 16)
    return Key(ino, off, snap, size, ktype, bytes(buf[pos + 40:pos + ku * 8]), seq)


# --------------------------------------------------------------------------- extent pointers

Ptr = namedtuple("Ptr", "dev offset cached unwritten gen")
Crc = namedtuple("Crc", "csum_type compression compressed uncompressed offset csum_lo csum_hi")


def parse_entries(val: bytes) -> list[tuple[Crc | None, Ptr]]:
    """Pointers of an extent value (``bch_extent_entry`` list), each with the checksum entry that governs it."""
    out, crc, p, n = [], None, 0, len(val)
    while p + 8 <= n:
        w = struct.unpack_from("<Q", val, p)[0]
        if w == 0:
            raise Bad("extent entry of type 0 bits")
        t = (w & -w).bit_length() - 1
        if t == 0:
            out.append((crc, Ptr((w >> 48) & 0xFF, (w >> 4) & ((1 << 44) - 1), (w >> 1) & 1, (w >> 3) & 1, w >> 56)))
            p += 8
        elif t == 1:  # crc32
            comp, unc, off = ((w >> 2) & 0x7F) + 1, ((w >> 9) & 0x7F) + 1, (w >> 16) & 0x7F
            crc = Crc((w >> 24) & 0xF, (w >> 28) & 0xF, comp, unc, off, w >> 32, 0)
            p += 8
        elif t == 2:  # crc64
            if p + 16 > n:
                raise Bad("crc64 entry cut")
            lo = struct.unpack_from("<Q", val, p + 8)[0]
            crc = Crc((w >> 40) & 0xF, (w >> 44) & 0xF, ((w >> 3) & 0x1FF) + 1, ((w >> 12) & 0x1FF) + 1,
                      (w >> 21) & 0x1FF, lo, w >> 48)
            p += 16
        elif t == 3:  # crc128
            if p + 24 > n:
                raise Bad("crc128 entry cut")
            lo, hi = struct.unpack_from("<QQ", val, p + 8)
            crc = Crc((w >> 56) & 0xF, (w >> 60) & 0xF, ((w >> 4) & 0x1FFF) + 1, ((w >> 17) & 0x1FFF) + 1,
                      (w >> 30) & 0x1FFF, lo, hi)
            p += 24
        elif t in (4, 5):  # stripe pointer, rebalance
            p += 8
        else:
            raise Bad(f"unknown extent entry type {t}")
    return out


# --------------------------------------------------------------------------- B-tree nodes

class Tree:
    """Reads B-tree nodes of one single-device volume."""

    def __init__(self, f, base: int, avail: int, sb: dict):
        self.f, self.base, self.avail, self.sb = f, base, avail, sb
        self.magic = struct.unpack_from("<Q", sb["uuid"], 0)[0] ^ BSET_MAGIC
        self.node_bytes = sb["node_sectors"] * 512
        self.block_bytes = sb["block_sectors"] * 512
        self.seq = 0
        self.max_jseq: int | None = None  # set by journal replay: newest journal sequence that reached the disk
        self.torn = 0                      # bsets ignored because the journal does not have their updates
        self.jint: dict[tuple[int, int], list[Key]] = {}  # (btree id, level > 0) -> journal keys of interior nodes
        self.last_range = ((0, 0, 0), (0, 0, 0))          # (min, max) position of the node parsed last

    def read(self, sector: int, nbytes: int) -> bytes:
        pos = sector * 512
        if sector < 0 or nbytes < 0 or pos + nbytes > self.avail:
            raise Bad("read outside the image")
        data = read_at(self.f, self.base + pos, nbytes)
        if len(data) != nbytes:
            raise Bad("image cut short")
        return data

    def node_keys(self, key: Key, btree_id: int, level: int) -> tuple[list[Key], int]:
        """The keys of the node ``key`` points to, bsets in write order (key, bset ordinal)."""
        if key.type not in (5, KT_BTREE_PTR_V2):
            raise Bad("not a B-tree pointer")
        if key.type == KT_BTREE_PTR_V2:
            if len(key.val) < 48:
                raise Bad("btree_ptr_v2 value too short")
            want_seq, written = struct.unpack_from("<QH", key.val, 8)
            ptrs = parse_entries(key.val[40:])
        else:
            want_seq, written, ptrs = None, 0, parse_entries(key.val)
        here = [p for _c, p in ptrs if p.dev == self.sb["dev_idx"] and not p.cached]
        if not here:
            raise Bad("node has no pointer on this device")
        data = self.read(here[0].offset, self.node_bytes)
        return self._parse_node(data, btree_id, level, want_seq, written * 512)

    def _parse_node(self, d: bytes, btree_id: int, level: int, want_seq, written: int) -> tuple[list[Key], int]:
        if struct.unpack_from("<Q", d, 16)[0] != self.magic:
            raise Bad("node magic mismatch")
        flags = struct.unpack_from("<Q", d, 24)[0]
        nid = (flags & 0xF) | (((flags >> 9) & 0xFFFF) << 4)
        if nid != btree_id or ((flags >> 4) & 0xF) != level:
            raise Bad("node is of another btree or level")
        # min_key and max_key are struct bpos (snapshot u32, offset u64, inode u64) at 32 and 52; ordered (inode, offset, snap)
        self.last_range = ((struct.unpack_from("<Q", d, 44)[0], struct.unpack_from("<Q", d, 36)[0],
                            struct.unpack_from("<I", d, 32)[0]),
                           (struct.unpack_from("<Q", d, 64)[0], struct.unpack_from("<Q", d, 56)[0],
                            struct.unpack_from("<I", d, 52)[0]))
        fmt = d[80:136]
        key_u64s, nr_fields = fmt[0], fmt[1]
        if nr_fields != 6 or not 1 <= key_u64s <= 40:
            raise Bad("node key format invalid")
        fmt_t = (key_u64s, list(fmt[2:8]), struct.unpack_from("<6Q", fmt, 8))
        out: list[Key] = []
        pos, first, ordinal = 0, True, 0
        seq0 = struct.unpack_from("<Q", d, BTREE_NODE_HDR)[0]
        if want_seq is not None and seq0 != want_seq:
            raise Bad("node sequence does not match its pointer")
        lenient = self.max_jseq is not None  # a volume that was not shut down: the bsets past the last good one are torn
        if lenient:
            written = 0
        while pos + 40 <= len(d) and (not written or pos < written):
            h = BTREE_NODE_HDR if first else pos + 16
            seq, jseq, bflags, ver, u64s = struct.unpack_from("<QQIHH", d, h)
            if not first and seq != seq0:
                break
            if lenient and not first and jseq > self.max_jseq:
                self.torn += 1  # updates the journal does not have
                break
            ctype = bflags & 0xF
            kstart = h + 24
            end = kstart + u64s * 8
            if end > len(d):
                if lenient and not first:
                    self.torn += 1
                    break
                raise Bad("bset past the end of its node")
            if ctype in (CSUM_CHACHA80, CSUM_CHACHA128):
                raise Closed("encrypted B-tree node")
            if ctype > CSUM_XXHASH:
                raise Bad("unknown bset checksum type")
            stored = struct.unpack_from("<Q", d, pos)[0]
            if ctype != CSUM_NONE and stored != checksum(ctype, d[pos + 16:end]):
                if lenient and not first:
                    self.torn += 1
                    break
                raise Bad("bset checksum mismatch")
            self._bset_keys(d, kstart, end, fmt_t, out)
            ordinal += 1
            nbytes = end - pos
            pos += -(-nbytes // self.block_bytes) * self.block_bytes
            first = False
            if not written and pos >= len(d):
                break
        return out, ordinal

    def _bset_keys(self, d: bytes, p: int, end: int, fmt, out: list[Key]) -> None:
        key_u64s, bits, foffs = fmt
        kw = key_u64s * 8
        total_bits = kw * 8
        while p < end:
            ku, b1, kt = d[p], d[p + 1], d[p + 2]
            if ku < 3 or p + ku * 8 > end:
                raise Bad("key length out of range")
            self.seq += 1
            if b1 & 0x7F == 0:
                if ku * 8 < kw:
                    raise Bad("packed key shorter than the format")
                big = int.from_bytes(d[p:p + kw], "little")
                shift, vals = total_bits, []
                for i in range(6):
                    shift -= bits[i]
                    if shift < 0:
                        raise Bad("key format wider than its words")
                    vals.append(((big >> shift) & ((1 << bits[i]) - 1)) + foffs[i])
                out.append(Key(vals[0], vals[1], vals[2] & 0xFFFFFFFF, vals[3] & 0xFFFFFFFF, kt,
                               bytes(d[p + kw:p + ku * 8]), self.seq))
            elif b1 & 0x7F == 1:
                if ku < BKEY_FULL_U64S:
                    raise Bad("full key too short")
                out.append(_full_key(d, p, kt, self.seq))
            else:
                raise Bad("unknown key format")
            p += ku * 8

    def leaves(self, root: Key, btree_id: int, level: int, limit: int, tick) -> Iterator[Key]:
        """Every leaf key of the tree below ``root`` (depth first, in key order)."""
        stack = [(root, level, 0)]
        visited = 0
        while stack:
            key, lvl, depth = stack.pop()
            tick()
            visited += 1
            if depth > 8 or visited > limit:
                raise Bad("B-tree deeper or larger than allowed")
            keys, _n = self.node_keys(key, btree_id, lvl)
            if lvl == 0:
                yield from keys
                continue
            children = self._children(keys, btree_id, lvl)
            stack.extend((k, lvl - 1, depth + 1) for k in reversed(children))

    def _children(self, keys: list[Key], btree_id: int, level: int) -> list[Key]:
        """The pointers of the interior node parsed last, in position order: a later key at a position replaces an
        earlier one, a deletion removes it; journal keys for this level that lie in the node's range come last."""
        lo, hi = self.last_range
        merged: dict[tuple[int, int, int], Key] = {}
        extra = [k for k in self.jint.get((btree_id, level), ()) if lo <= (k.inode, k.offset, k.snapshot) <= hi]
        for k in (*keys, *extra):
            pos = (k.inode, k.offset, k.snapshot)
            if k.type in (KT_DELETED, KT_WHITEOUT, KT_HASH_WHITEOUT):
                merged.pop(pos, None)
            elif k.type in (KT_BTREE_PTR, KT_BTREE_PTR_V2):
                merged[pos] = k
        return [merged[p] for p in sorted(merged)]
