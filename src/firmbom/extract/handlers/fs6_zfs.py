"""ZFS pools on one device or file (a single vdev, or one side of a mirror): the file systems' files.

Layout from the OpenZFS sources (``include/sys/spa.h`` blkptr and DVA, ``zio.h`` checksum and compression enums,
``dnode.h``, ``dmu_objset.h``, ``dsl_dir.h`` and ``dsl_dataset.h`` bonus structures, ``zap_impl.h`` and ``zap_leaf.h``
for micro and fat ZAP, ``sa_impl.h`` system attributes, ``zfs_znode.h``) and the on-disk specification (ZFS On-Disk
Specification, Sun 2006, https://www.giis.co.in/Zfs_ondiskformat.pdf). Nothing here is copied from those sources.

A device holds four 256 KiB labels (two at the start, two at the end). Each label carries the pool configuration as an
XDR name-value list at 16 KiB and an uberblock array at 128 KiB. The uberblock with the highest transaction group whose
magic is right points (a block pointer, the Meta Object Set) at the MOS; its object directory names ``root_dataset``;
the DSL directory and dataset objects give each file system's object set; the ZPL master node names the root directory
(a ZAP object) and the system-attribute layout; directories are ZAP objects, files are objects whose blocks are found
through the dnode's block-pointer tree.

Read: little-endian pools; blocks stored with compression off, ``lzjb``, ``zle``, ``lz4``, gzip (all levels) or
``zstd``; embedded block pointers; micro and fat ZAP; system-attribute and old znode bonus buffers (mode, size, symlink
target, owner). Every block read is checked against its block pointer's checksum (fletcher4 or SHA-256); a block that
does not agree is never used (a directory or the object it belongs to is dropped with a warning; a file block is
replaced by zeros with a warning). Entries are listed under the data set's name (``pool/fs/...``); snapshots, clones'
origins, volumes (zvols), extended-attribute directories, ACLs and the ZFS intent log are not read. Pools on several
top-level devices, RAID-Z, encrypted data sets, gang blocks, big-endian pools and unsupported checksums are named with
the reason and read no further.
"""

from __future__ import annotations

import hashlib
import io
import operator
import struct
import zlib
from typing import Iterator

from ..base import Handler, NotThisFormat, read_at
from ..codecs import CodecError, lz4block, lzjb
from ._fsio import MAX_DEPTH, add_stream

try:  # optional
    import zstandard as _zstd
except ImportError:  # pragma: no cover - depends on the environment
    _zstd = None

LABEL = 256 << 10
NV_OFF, NV_SIZE = 16 << 10, 112 << 10
UB_OFF, UB_SIZE = 128 << 10, 128 << 10
BOOT = 4 << 20
UB_MAGIC = 0x00BAB10C
BP = 128
MAX_BLOCK = 16 << 20
MAX_ITEMS = 2_000_000
ZAP_MICRO, ZAP_HEADER, ZAP_LEAF = 0x8000000000000003, 0x8000000000000001, 0x8000000000000000
ZAP_MAGIC = 0x2F52AB2AB
LEAF_MAGIC = 0x2AB1EAF
SA_MAGIC = 0x2F505A
CK_OFF, CK_LABEL, CK_F2, CK_F4, CK_SHA256, CK_INHERIT, CK_ON = 2, 3, 6, 7, 8, 0, 1
C_OFF, C_LZJB, C_EMPTY, C_ZLE, C_LZ4, C_ZSTD = 2, 3, 4, 14, 15, 16
DT_DIR, DT_REG, DT_LNK = 4, 8, 10
DT_NAMES = {1: "fifo", 2: "chardev", 6: "blockdev", 12: "socket"}


class _Bad(Exception):
    """A block or structure cannot be trusted."""


class _Closed(Exception):
    """Understood, but not readable by design (the reason is the message)."""


# --------------------------------------------------------------------------- name-value lists (XDR)

def _xdr_list(buf: bytes, pos: int, depth: int = 0) -> tuple[dict, int]:
    """Pairs of an nvlist body (after its version and flags words) up to the terminator."""
    if depth > 8:
        raise _Bad("nvlist nests too deeply")
    out: dict = {}
    n = len(buf)
    while True:
        if pos + 8 > n:
            raise _Bad("nvlist cut")
        enc, dec = struct.unpack_from(">II", buf, pos)
        if enc == 0 and dec == 0:
            return out, pos + 8
        if enc < 20 or pos + enc > n or len(out) > 512:
            raise _Bad("nvlist pair out of range")
        end = pos + enc
        nlen = struct.unpack_from(">I", buf, pos + 8)[0]
        p = pos + 12 + ((nlen + 3) & ~3)
        if nlen > 256 or p + 8 > end:
            raise _Bad("nvlist name out of range")
        name = buf[pos + 12:pos + 12 + nlen].decode("utf-8", "replace")
        typ, nel = struct.unpack_from(">II", buf, p)
        p += 8
        val = _xdr_value(buf, p, end, typ, nel, depth)
        if val is not None:
            out[name] = val
        pos = end


def _xdr_value(buf: bytes, p: int, end: int, typ: int, nel: int, depth: int):
    if typ == 8 and p + 8 <= end:  # uint64
        return struct.unpack_from(">Q", buf, p)[0]
    if typ in (5, 6) and p + 4 <= end:  # int32, uint32
        return struct.unpack_from(">I", buf, p)[0]
    if typ == 7 and p + 8 <= end:
        return struct.unpack_from(">q", buf, p)[0]
    if typ == 9 and p + 4 <= end:  # string
        ln = struct.unpack_from(">I", buf, p)[0]
        if p + 4 + ln > end:
            raise _Bad("nvlist string out of range")
        return buf[p + 4:p + 4 + ln].decode("utf-8", "replace").rstrip("\x00")
    if typ == 19:  # nested list: version, flags, pairs
        return _xdr_list(buf, p + 8, depth + 1)[0]
    if typ == 20:  # array of lists
        out = []
        for _ in range(min(nel, 256)):
            d, p = _xdr_list(buf, p + 8, depth + 1)
            out.append(d)
        return out
    return None


def parse_label_config(blob: bytes) -> dict:
    if len(blob) < 12 or blob[0] != 1:
        raise _Bad("label configuration is not XDR encoded")
    return _xdr_list(blob, 12)[0]


# --------------------------------------------------------------------------- the pool

def _fletcher4(data: bytes) -> tuple[int, int, int, int]:
    n = len(data) // 4
    words = struct.unpack(f"<{n}I", data[:4 * n])
    co = _coeffs(n)
    m = (1 << 64) - 1
    return (sum(words) & m, sum(map(operator.mul, words, co[0])) & m, sum(map(operator.mul, words, co[1])) & m,
            sum(map(operator.mul, words, co[2])) & m)


_COEFF: dict[int, tuple[list[int], list[int], list[int]]] = {}


def _coeffs(n: int):
    c = _COEFF.get(n)
    if c is None:
        if len(_COEFF) > 8:
            _COEFF.clear()
        k = [n - i for i in range(n)]
        c = (k, [x * (x + 1) // 2 for x in k], [x * (x + 1) * (x + 2) // 6 for x in k])
        _COEFF[n] = c
    return c


class _Pool:
    def __init__(self, f, base: int, avail: int, top_id: int):
        self.f, self.base, self.avail, self.top_id = f, base, avail, top_id
        self.bad_blocks = 0

    def phys(self, off: int, n: int) -> bytes:
        if off < 0 or n <= 0 or n > MAX_BLOCK or off + n > self.avail:
            raise _Bad("block lies outside the device")
        data = read_at(self.f, self.base + off, n)
        if len(data) != n:
            raise _Bad("device ends inside a block")
        return data

    def read_bp(self, bp: bytes) -> bytes | None:
        """The logical bytes a block pointer addresses (None for a hole); raises ``_Bad`` when they cannot be trusted."""
        prop = struct.unpack_from("<Q", bp, 48)[0]
        if prop >> 39 & 1:
            return self._embedded(bp, prop)
        d0, d1 = struct.unpack_from("<QQ", bp, 0)
        if d0 == 0 and d1 == 0:
            return None
        if prop >> 63 == 0:
            raise _Closed("big-endian block")
        if prop >> 61 & 1:
            raise _Closed("encrypted data set")
        lsize = ((prop & 0xFFFF) + 1) << 9
        comp = prop >> 32 & 0x7F
        return self._decompress(self.raw_block(bp, 0), comp, lsize)

    def raw_block(self, bp: bytes, depth: int) -> bytes:
        """The stored (compressed) bytes of a block pointer, checked against its checksum. The block's copies (up to
        three DVAs) are tried in turn; a gang block is the concatenation of the blocks its header points to."""
        prop = struct.unpack_from("<Q", bp, 48)[0]
        psize = (((prop >> 16) & 0xFFFF) + 1) << 9
        ck = prop >> 40 & 0xFF
        last: Exception | None = None
        for i in range(3):
            d0, d1 = struct.unpack_from("<QQ", bp, 16 * i)
            if d0 == 0 and d1 == 0:
                continue
            try:
                if d1 >> 63:
                    cands = [self._gang(d0 >> 32, d1 & ((1 << 63) - 1), psize, depth)]
                else:
                    cands = self.dva_copies(d0 >> 32, (d1 & ((1 << 63) - 1)) << 9, psize)
                for raw in cands:
                    try:
                        self._check(raw, ck, bp[96:128])
                        return raw
                    except _Bad as ex:
                        last = ex
            except (_Bad, struct.error) as ex:
                last = ex
        raise _Bad(str(last) if last else "block has no copy")

    def dva_copies(self, vdev: int, off: int, n: int) -> Iterator[bytes]:
        """Every stored copy a device layout offers for one DVA (a mirror has one per side)."""
        yield self.dva_read(vdev, off, n)

    def dva_read(self, vdev: int, off: int, n: int) -> bytes:
        """``n`` bytes at ``off`` of the top-level device ``vdev`` (offset as in a DVA, after the labels)."""
        if vdev != self.top_id:
            raise _Closed(f"block on top-level device {vdev}, which is not this file's")
        return self.phys(off + BOOT, n)

    def _gang(self, vdev: int, off_sectors: int, psize: int, depth: int) -> bytes:
        if depth > 4:
            raise _Bad("gang blocks nest too deeply")
        hdr = self.dva_read(vdev, off_sectors << 9, 512)
        out = bytearray()
        for i in range(3):
            child = hdr[BP * i:BP * (i + 1)]
            if child[:16] == bytes(16):
                continue
            out += self.raw_block(child, depth + 1)
        if len(out) != psize:
            raise _Bad("gang block pieces do not add up to the block's size")
        return bytes(out)

    def _embedded(self, bp: bytes, prop: int) -> bytes:
        lsize, psize, comp = (prop & 0x1FFFFFF) + 1, (prop >> 25 & 0x7F) + 1, prop >> 32 & 0x7F
        payload = bp[0:48] + bp[56:80] + bp[88:128]
        if psize > len(payload):
            raise _Bad("embedded block too large")
        return self._decompress(payload[:psize], comp, lsize)

    @staticmethod
    def _check(raw: bytes, ck: int, want: bytes) -> None:
        if ck in (CK_OFF,):
            return
        if ck in (CK_ON, CK_INHERIT, CK_F4):
            got = struct.pack("<4Q", *_fletcher4(raw))
        elif ck == CK_SHA256:
            d = hashlib.sha256(raw).digest()  # stored as four words, each 8 digest bytes reversed
            got = b"".join(d[i:i + 8][::-1] for i in range(0, 32, 8))
        else:
            raise _Closed(f"checksum type {ck} is not supported")
        if got != want:
            raise _Bad("block checksum mismatch")

    @staticmethod
    def _decompress(raw: bytes, comp: int, lsize: int) -> bytes:
        if lsize > MAX_BLOCK:
            raise _Bad("block too large")
        if comp in (C_OFF, 0):
            return raw[:lsize].ljust(lsize, b"\0")
        if comp == C_EMPTY:
            return bytes(lsize)
        try:
            if comp == C_LZJB or comp == 1:
                out = lzjb.decompress(raw, lsize, lsize)
            elif comp == C_LZ4:
                clen = struct.unpack_from(">I", raw, 0)[0]
                if clen > len(raw) - 4:
                    raise _Bad("lz4 length")
                out = lz4block.decompress(raw[4:4 + clen], lsize, lsize)
            elif 5 <= comp <= 13:
                out = zlib.decompressobj().decompress(raw, lsize)
            elif comp == C_ZLE:
                out = _zle(raw, lsize)
            elif comp == C_ZSTD:
                if _zstd is None:
                    raise _Closed("zstd compression needs the zstandard module")
                clen = struct.unpack_from(">I", raw, 0)[0]  # then version and level (4 bytes), then the frame
                try:
                    # ZFS writes magicless frames: put the magic back
                    frame = b"\x28\xb5\x2f\xfd" + raw[8:8 + clen]
                    out = _zstd.ZstdDecompressor().stream_reader(io.BytesIO(frame)).read(lsize + 1)
                except _zstd.ZstdError as ex:
                    raise _Bad(f"zstd: {ex}") from ex
            else:
                raise _Closed(f"compression type {comp} is not supported")
        except (CodecError, zlib.error, struct.error, ValueError) as ex:
            raise _Bad(f"decompression failed ({ex})") from ex
        if len(out) != lsize:
            raise _Bad("decompressed length differs from the block pointer")
        return out


def _zle(raw: bytes, lsize: int, n: int = 64) -> bytes:
    """ZLE (zle.c, level 64): a control byte b gives a run of b + 1; up to ``n`` it is that many literal bytes, above it
    a run of zeros of b + 1 - n."""
    out = bytearray()
    i = 0
    while len(out) < lsize and i < len(raw):
        ln = raw[i] + 1
        i += 1
        if ln <= n:
            out += raw[i:i + ln]
            i += ln
        else:
            out += bytes(ln - n)
    return bytes(out[:lsize])

# --------------------------------------------------------------------------- objects

class _Dnode:
    def __init__(self, pool: _Pool, raw: bytes):
        if len(raw) < 512:
            raise _Bad("short dnode")
        self.pool = pool
        self.type, self.indshift, self.nlevels, self.nblkptr, self.bonustype = raw[0], raw[1], raw[2], raw[3], raw[4]
        self.datablksz = struct.unpack_from("<H", raw, 8)[0] << 9
        bonuslen = struct.unpack_from("<H", raw, 10)[0]
        self.maxblkid = struct.unpack_from("<Q", raw, 16)[0]
        self.slots = 1 + raw[12]
        if len(raw) < 512 * self.slots or not 1 <= self.nblkptr <= 3 or self.nlevels > 8:
            raise _Bad("dnode fields out of range")
        self.bps = [raw[64 + BP * i:64 + BP * (i + 1)] for i in range(self.nblkptr)]
        bstart = 64 + BP * self.nblkptr
        self.bonus = raw[bstart:bstart + bonuslen]
        self.spill = raw[512 * self.slots - BP:512 * self.slots] if raw[7] & 4 else None
        if self.type and not 9 <= self.indshift <= 17 and self.nlevels > 1:
            raise _Bad("indirect block shift out of range")
        self._cache: dict[int, bytes] = {}

    def block(self, blkid: int) -> bytes:
        """Logical block ``blkid`` (zeros for a hole)."""
        L = self.nlevels
        if L == 0:
            return bytes(self.datablksz)
        epb = (1 << self.indshift) // BP if L > 1 else 1
        top = blkid // (epb ** (L - 1)) if L > 1 else blkid
        if top >= self.nblkptr:
            return bytes(self.datablksz)
        bp = self.bps[top]
        for lvl in range(L - 1, 0, -1):
            blk = self._level(bp, lvl)
            if blk is None:
                return bytes(self.datablksz)
            idx = (blkid // (epb ** (lvl - 1))) % epb
            bp = blk[idx * BP:(idx + 1) * BP]
        data = self.pool.read_bp(bp)
        return bytes(self.datablksz) if data is None else data

    def _level(self, bp: bytes, lvl: int) -> bytes | None:
        key = struct.unpack_from("<QQ", bp, 0)[1] * 4 + lvl
        c = self._cache.get(key)
        if c is None:
            c = self.pool.read_bp(bp)
            if c is not None and len(c) != 1 << self.indshift:
                raise _Bad("indirect block has the wrong size")
            if len(self._cache) > 64:
                self._cache.clear()
            if c is not None:
                self._cache[key] = c
        return c

    def read(self, pos: int, n: int) -> bytes:
        """Bytes ``pos..pos+n`` of the object's data (the object must be addressed by blocks)."""
        out = bytearray()
        bs = self.datablksz
        if bs == 0:
            raise _Bad("object has no data blocks")
        while len(out) < n:
            blk = self.block(pos // bs)
            off = pos % bs
            take = blk[off:off + n - len(out)]
            if not take:
                break
            out += take
            pos += len(take)
        return bytes(out)

    def data_blocks(self, size: int) -> Iterator[bytes]:
        bs = self.datablksz
        for b in range((size + bs - 1) // bs if bs else 0):
            yield self.block(b)


class _Objset:
    def __init__(self, pool: _Pool, bp: bytes):
        data = pool.read_bp(bp)
        if data is None or len(data) < 704 + 8:
            raise _Bad("object set is empty")
        self.pool = pool
        self.meta = _Dnode(pool, data[:512])
        self.os_type = struct.unpack_from("<Q", data, 704)[0]

    def dnode(self, obj: int) -> _Dnode:
        if obj <= 0 or obj * 512 >= (self.meta.maxblkid + 1) * self.meta.datablksz:
            raise _Bad(f"object {obj} out of range")
        raw = self.meta.read(obj * 512, 512)
        if len(raw) < 512:
            raise _Bad(f"object {obj} unreadable")
        extra = raw[12]
        if extra:
            raw = self.meta.read(obj * 512, 512 * (1 + extra))
        return _Dnode(self.pool, raw)


# --------------------------------------------------------------------------- ZAP

def zap_entries(dn: _Dnode) -> dict[str, list[int]]:
    """name -> integers of a ZAP object (micro or fat)."""
    first = dn.block(0)
    if len(first) < 64:
        raise _Bad("ZAP block too small")
    typ = struct.unpack_from("<Q", first, 0)[0]
    if typ == ZAP_MICRO:
        out = {}
        for i in range(64, len(first) - 63, 64):
            val, _cd = struct.unpack_from("<QI", first, i)
            name = first[i + 14:i + 64].split(b"\0", 1)[0]
            if name:
                out[name.decode("utf-8", "replace")] = [val]
        return out
    if typ != ZAP_HEADER or struct.unpack_from("<Q", first, 8)[0] != ZAP_MAGIC:
        raise _Bad("not a ZAP object")
    bsz = len(first)
    shift = bsz.bit_length() - 1
    tblk, tnum, tshift = struct.unpack_from("<QQQ", first, 16)
    if tshift > 24:
        raise _Bad("ZAP pointer table too large")
    entries = 1 << tshift
    if tblk == 0:
        ptrs = struct.unpack_from(f"<{min(entries, bsz // 16)}Q", first, bsz // 2)
    else:
        raw = b"".join(dn.block(tblk + i) for i in range(min(tnum, 4096)))
        ptrs = struct.unpack_from(f"<{min(entries, len(raw) // 8)}Q", raw, 0)
    out: dict[str, list[int]] = {}
    for leaf in sorted(set(ptrs)):
        _leaf(dn.block(leaf), shift, out)
        if len(out) > MAX_ITEMS:
            raise _Bad("ZAP object has too many entries")
    return out


def _leaf(blk: bytes, shift: int, out: dict) -> None:
    if len(blk) < 48 or struct.unpack_from("<QQQI", blk, 0)[0] != ZAP_LEAF or struct.unpack_from("<I", blk, 24)[0] != LEAF_MAGIC:
        raise _Bad("ZAP leaf header")
    cbase = 48 + (2 << (shift - 5))
    nchunks = (len(blk) - cbase) // 24

    def chain(c: int, nbytes: int) -> bytes:
        buf = bytearray()
        hops = 0
        while c != 0xFFFF and len(buf) < nbytes and hops < nchunks:
            if c >= nchunks:
                raise _Bad("ZAP array chunk out of range")
            o = cbase + 24 * c
            if blk[o] != 251:
                raise _Bad("ZAP array chunk type")
            buf += blk[o + 1:o + 22]
            c = struct.unpack_from("<H", blk, o + 22)[0]
            hops += 1
        return bytes(buf[:nbytes])

    for i in range(nchunks):
        o = cbase + 24 * i
        if blk[o] != 252:
            continue
        ilen = blk[o + 1]
        name_c, name_n, val_c, val_n = struct.unpack_from("<HHHH", blk, o + 4)
        name = chain(name_c, name_n).split(b"\0", 1)[0].decode("utf-8", "replace")
        if ilen not in (1, 2, 4, 8) or val_n > 4096:
            raise _Bad("ZAP value shape")
        raw = chain(val_c, ilen * val_n)
        if len(raw) != ilen * val_n:
            raise _Bad("ZAP value cut")
        out[name] = [int.from_bytes(raw[k:k + ilen], "big") for k in range(0, len(raw), ilen)]


# --------------------------------------------------------------------------- ZPL

class _Zpl:
    def __init__(self, os_: _Objset):
        self.os = os_
        master = zap_entries(os_.dnode(1))
        if "ROOT" not in master:
            raise _Bad("no ROOT in the master node")
        self.root = master["ROOT"][0]
        self.layouts: dict[int, list[int]] = {}
        self.regs: dict[str, tuple[int, int]] = {}
        sa = master.get("SA_ATTRS")
        if sa:
            self._load_sa(sa[0])

    def _load_sa(self, obj: int) -> None:
        top = zap_entries(self.os.dnode(obj))
        reg = zap_entries(self.os.dnode(top["REGISTRY"][0]))
        for name, v in reg.items():
            self.regs[name] = (v[0] & 0xFFFF, (v[0] >> 24) & 0xFF)  # attribute number, fixed length (0: variable)
        for name, v in zap_entries(self.os.dnode(top["LAYOUTS"][0])).items():
            if name.isdigit():
                self.layouts[int(name)] = v

    def attrs(self, dn: _Dnode) -> dict[str, bytes]:
        """System attributes of an object by name (``ZPL_MODE`` ...) from its bonus buffer."""
        b = dn.bonus
        if dn.bonustype == 17:  # old znode
            keys = ("ZPL_ATIME", 16), ("ZPL_MTIME", 16), ("ZPL_CTIME", 16), ("ZPL_CRTIME", 16), ("ZPL_GEN", 8), \
                ("ZPL_MODE", 8), ("ZPL_SIZE", 8), ("ZPL_PARENT", 8), ("ZPL_LINKS", 8), ("ZPL_XATTR", 8), ("ZPL_RDEV", 8), \
                ("ZPL_FLAGS", 8), ("ZPL_UID", 8), ("ZPL_GID", 8)
            out, p = {}, 0
            for k, ln in keys:
                out[k] = b[p:p + ln]
                p += ln
            if len(b) > 264:
                out["ZPL_SYMLINK"] = b[264:]
            return out
        if dn.bonustype != 44 or len(b) < 8:
            raise _Bad("no system attributes")
        out = self._sa_buffer(b)
        if dn.spill is not None:  # attributes that did not fit the bonus buffer continue in a spill block
            blk = dn.pool.read_bp(dn.spill)
            if blk is not None:
                out.update(self._sa_buffer(blk))
        return out

    def _sa_buffer(self, b: bytes) -> dict[str, bytes]:
        if len(b) < 8 or struct.unpack_from("<I", b, 0)[0] != SA_MAGIC:
            raise _Bad("system-attribute buffer has no magic")
        info = struct.unpack_from("<H", b, 4)[0]
        hdr = ((info >> 10) & 7) << 3
        layout = self.layouts.get(info & 0x3FF)
        if layout is None or hdr < 8 or hdr > len(b):
            raise _Bad("unknown system-attribute layout")
        by_num = {num: (name, ln) for name, (num, ln) in self.regs.items()}
        out, p, lens = {}, hdr, 0
        for num in layout:
            name, ln = by_num.get(num, (None, None))
            if name is None:
                raise _Bad("system attribute not registered")
            if ln == 0:
                if 6 + 2 * lens + 2 > hdr:
                    raise _Bad("system-attribute lengths cut")
                ln = struct.unpack_from("<H", b, 6 + 2 * lens)[0]
                lens += 1
            out[name] = b[p:p + ln]
            p += ln
            if p > len(b):
                break
        return out

def _u64(b: bytes | None, default: int = 0) -> int:
    return int.from_bytes(b, "little") if b else default


# --------------------------------------------------------------------------- the pool's labels and the handler

def _read_config(f, base: int, avail: int) -> tuple[dict, int, bytes]:
    """(configuration of the first label that parses, its label offset, its uberblock array)."""
    spots = [0, LABEL] + ([avail - 2 * LABEL, avail - LABEL] if avail >= 4 * LABEL else [])
    last: Exception | None = None
    for lo in spots:
        if lo < 0:
            continue
        blob = read_at(f, base + lo + NV_OFF, NV_SIZE)
        if len(blob) < NV_SIZE:
            continue
        try:
            cfg = parse_label_config(blob)
        except (_Bad, struct.error) as ex:
            last = ex
            continue
        if "name" in cfg and "pool_guid" in cfg and isinstance(cfg.get("vdev_tree"), dict):
            return cfg, lo, read_at(f, base + lo + UB_OFF, UB_SIZE)
    raise NotThisFormat(f"zfs: no readable label ({last})" if last else "zfs: no label")


def _best_uberblock(arr: bytes, ashift: int) -> tuple[int, bytes] | None:
    slot = max(1 << ashift, 1024)
    best: tuple[int, bytes] | None = None
    for i in range(0, len(arr) - slot + 1, slot):
        magic, version, txg = struct.unpack_from("<QQQ", arr, i)
        if magic != UB_MAGIC or version == 0 or version > 5000:
            continue
        if best is None or txg > best[0]:
            best = (txg, arr[i:i + slot])
    return best


class Zfs(Handler):
    name = "zfs"
    fmt = "zfs"
    magics = [(NV_OFF, b"\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01")]
    is_filesystem = True
    carvable = False
    priority = 60

    def probe(self, f, offset, size):
        try:
            cfg, _lo, arr = _read_config(f, offset, size - offset)
        except NotThisFormat:
            return None
        tree = cfg["vdev_tree"]
        ub = _best_uberblock(arr, int(tree.get("ashift", 9) or 9) if isinstance(tree.get("ashift", 9), int) else 9)
        if ub is None:
            return None
        return self.match(offset, None, pool=cfg["name"], txg=ub[0], version=cfg.get("version"))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            avail = f.tell() - offset
            cfg, _lo, arr = _read_config(f, offset, avail)
            tree = cfg["vdev_tree"]
            top_id = tree.get("id", 0) if isinstance(tree.get("id", 0), int) else 0
            ctx.meta["zfs"] = {"pool": cfg["name"], "guid": cfg["pool_guid"], "vdev_type": tree.get("type"),
                               "version": cfg.get("version"), "ashift": tree.get("ashift")}
            ub = _best_uberblock(arr, tree.get("ashift", 9) if isinstance(tree.get("ashift", 9), int) else 9)
            if ub is None:
                raise NotThisFormat("zfs: no uberblock")
            ctx.meta["zfs"]["txg"] = ub[0]
            kind = tree.get("type")
            if kind in ("raidz", "draid") or (kind == "root" and len(tree.get("children") or []) > 1):
                self._closed(ctx, f"{kind} vdev: the blocks are spread over several devices")
                return
            if kind == "mirror" or kind == "root":
                ctx.meta["zfs"]["mirror"] = True
            if int(cfg.get("vdev_children", 1) or 1) > 1:
                self._closed(ctx, f"pool has {cfg.get('vdev_children')} top-level devices; only this file's are read")
                top_note = True
            else:
                top_note = False
            pool = _Pool(f, offset, avail, top_id)
            try:
                self._walk(pool, ub[1][40:40 + BP], cfg["name"], ctx)
            except _Closed as ex:
                self._closed(ctx, str(ex))
            except (_Bad, struct.error, KeyError, IndexError, ValueError, OSError) as ex:
                if not ctx.entries and not top_note:
                    raise NotThisFormat(f"zfs: {ex}") from ex
                ctx.warn(f"zfs: reading stopped ({ex})")

    @staticmethod
    def _closed(ctx, why: str) -> None:
        ctx.add_other("zfs-pool", "zfs-unread")
        ctx.warn(f"zfs: {why}")

    def _walk(self, pool: _Pool, root_bp: bytes, pool_name: str, ctx) -> None:
        mos = _Objset(pool, root_bp)
        directory = zap_entries(mos.dnode(1))
        if "root_dataset" not in directory:
            raise _Bad("object directory has no root_dataset")
        stack = [(pool_name, directory["root_dataset"][0], 0)]
        seen = set()
        while stack:
            ctx.check()
            name, dir_obj, depth = stack.pop()
            if dir_obj in seen or depth > 32:
                continue
            seen.add(dir_obj)
            dd = mos.dnode(dir_obj).bonus
            if len(dd) < 40:
                raise _Bad("DSL directory bonus too short")
            head, children = struct.unpack_from("<Q", dd, 8)[0], struct.unpack_from("<Q", dd, 32)[0]
            for cname, v in sorted(zap_entries(mos.dnode(children)).items(), reverse=True) if children else []:
                if not cname.startswith("$"):
                    stack.append((f"{name}/{cname}", v[0], depth + 1))
            ds = mos.dnode(head).bonus
            if len(ds) < 128 + BP:
                raise _Bad("DSL dataset bonus too short")
            try:
                os_ = _Objset(pool, ds[128:128 + BP])
                if os_.os_type != 2:
                    ctx.add_other(name.replace("/", "_") + "#volume", "zfs-volume")
                    ctx.warn(f"zfs: {name}: not a file system (type {os_.os_type}), not read")
                    continue
                self._dataset(os_, name, ctx)
            except _Closed as ex:
                ctx.warn(f"zfs: {name}: {ex}")
                ctx.add_other(name.replace("/", "_") + "#unread", "zfs-unread")
            except (_Bad, struct.error, KeyError, IndexError, ValueError) as ex:
                ctx.warn(f"zfs: {name}: data set unreadable ({ex})")

    def _dataset(self, os_: _Objset, name: str, ctx) -> None:
        zpl = _Zpl(os_)
        ctx.add_dir(name)
        stack = [(zpl.root, name, 0)]
        seen = {zpl.root}
        n = 0
        while stack:
            ctx.check()
            obj, prefix, depth = stack.pop()
            if depth > MAX_DEPTH:
                ctx.warn(f"zfs: {prefix}: directory depth limit")
                continue
            try:
                ents = zap_entries(os_.dnode(obj))
            except (_Bad, _Closed, struct.error, KeyError, IndexError) as ex:
                ctx.warn(f"zfs: {prefix}: directory unreadable ({ex})")
                continue
            for ename, vals in sorted(ents.items(), reverse=True):
                n += 1
                if n > MAX_ITEMS:
                    ctx.warn("zfs: entry limit reached")
                    return
                child, typ = vals[0] & ((1 << 48) - 1), vals[0] >> 60
                rel = f"{prefix}/{ename.replace('/', '_')}"
                if typ == DT_DIR:
                    ctx.add_dir(rel)
                    if child not in seen:
                        seen.add(child)
                        stack.append((child, rel, depth + 1))
                else:
                    self._entry(os_, zpl, ctx, rel, child, typ)

    def _entry(self, os_: _Objset, zpl: _Zpl, ctx, rel: str, obj: int, typ: int) -> None:
        try:
            dn = os_.dnode(obj)
            a = zpl.attrs(dn)
            mode = _u64(a.get("ZPL_MODE"))
            size = _u64(a.get("ZPL_SIZE"))
            perm = mode & 0o7777 or None
            fmt = mode & 0o170000
            if typ == DT_LNK or fmt == 0o120000:
                tgt = a.get("ZPL_SYMLINK")
                if not tgt and size:
                    tgt = dn.read(0, min(size, 4096))
                ctx.add_symlink(rel, tgt[:size].split(b"\0")[0], perm)
                return
            if typ in DT_NAMES or fmt in (0o020000, 0o060000, 0o010000, 0o140000):
                ctx.add_other(rel, DT_NAMES.get(typ, "special"))
                return
        except (_Bad, _Closed, struct.error, IndexError, KeyError) as ex:
            ctx.warn(f"zfs: {rel}: not read ({ex})")
            ctx.add_other(rel, "zfs-unread")
            return

        def gen():
            try:
                yield from dn.data_blocks(size)
            except (_Bad, _Closed, struct.error, IndexError) as ex:
                ctx.warn(f"zfs: {rel}: block unreadable ({ex}); the rest is zeros")
        add_stream(ctx, rel, size, gen(), mode=perm)


HANDLERS = [Zfs]
