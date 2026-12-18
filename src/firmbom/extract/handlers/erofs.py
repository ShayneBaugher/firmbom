"""EROFS (Android 10+ system/vendor partitions, Linux erofs).

Superblock at 1024 (magic 0xE0F5E1E2, little endian). Inodes are 32-byte slots starting at
meta_blkaddr; compact (32 B) and extended (64 B) inodes are both handled. Data layouts:
FLAT_PLAIN and FLAT_INLINE (tail packed after the inode and its xattrs), CHUNK_BASED with chunk
index tables, and the compressed layouts (z_erofs): full and compact (2/4-byte) lcluster indexes, big
pclusters, ztailpacking (inline last pcluster), fragments in the packed inode (tail or whole file),
deduplicated partial pclusters, shifted and interlaced uncompressed pclusters, with LZ4 (0padding and
legacy), MicroLZMA, DEFLATE and Zstandard. Anything else (an unknown algorithm, extra devices) is
recorded as ``other`` with the type ``erofs-compressed-unsupported`` and a warning.
Directories use blocks of erofs_dirent records (nid u64, nameoff u16, file_type u8, reserved u8).
"""

from __future__ import annotations

import stat
import struct
from typing import Any

from ..base import ExtractContext, Handler, Match, NotThisFormat, Window, read_at

EROFS_MAGIC = b"\xe2\xe1\xf5\xe0"
SB_OFF = 1024
SB_SIZE = 128
INODE_SLOT = 32
LAYOUT_PLAIN = 0
LAYOUT_COMP_FULL = 1
LAYOUT_INLINE = 2
LAYOUT_COMP_COMPACT = 3
LAYOUT_CHUNK = 4
CHUNK_INDEXES = 0x20
DIRENT = 12
MAX_DEPTH = 256
MAX_DIR_BYTES = 16 << 20
MAX_LINK = 4096
MAX_INMEM = 256 << 20
UNSUPPORTED = "erofs-compressed-unsupported"
CORRUPT = "erofs-corrupt"

# --- compressed files (z_erofs), after Linux fs/erofs/{erofs_fs.h,zmap.c,decompressor*.c}
FEAT_ZERO_PADDING = 0x1
FEAT_COMPR_CFGS = 0x2
ALG_LZ4, ALG_LZMA, ALG_DEFLATE, ALG_ZSTD = 0, 1, 2, 3
ADV_COMPACTED_2B = 0x1
ADV_BIG_PCLUSTER_1 = 0x2
ADV_BIG_PCLUSTER_2 = 0x4
ADV_INLINE_PCLUSTER = 0x8  # ztailpacking: the last pcluster sits in the metadata after the indexes
ADV_INTERLACED_PCLUSTER = 0x10
ADV_FRAGMENT_PCLUSTER = 0x20  # the tail (or the whole file) lives in the packed inode
FRAGMENT_INODE_BIT = 7
LC_PLAIN, LC_HEAD1, LC_NONHEAD, LC_HEAD2 = 0, 1, 2, 3
D0_CBLKCNT = 1 << 11
LI_PARTIAL_REF = 1 << 15
MAX_LCLUSTERS = 1 << 22


class _Bad(Exception):
    """Corrupt or out-of-bounds structure."""


class _Unsupported(Exception):
    """Valid structure using a feature not decoded here."""


class _Region:
    def __init__(self, f: Any, start: int, end: int):
        self.f = f
        self.start = start
        self.size = max(0, end - start)

    def check(self, pos: int, n: int) -> None:
        if pos < 0 or n < 0 or pos + n > self.size:
            raise _Bad(f"read of {n} bytes at {pos:#x} is outside the image ({self.size:#x} bytes)")

    def read(self, pos: int, n: int) -> bytes:
        self.check(pos, n)
        self.f.seek(self.start + pos)
        data = self.f.read(n)
        if len(data) != n:
            raise _Bad("short read")
        return data

    def stream(self, pos: int, n: int) -> Window:
        self.check(pos, n)
        return Window(self.f, self.start + pos, n)


class _Erofs:
    def __init__(self, f: Any, start: int, end: int):
        self.rg = _Region(f, start, end)
        sb = self.rg.read(SB_OFF, SB_SIZE)
        if sb[:4] != EROFS_MAGIC:
            raise _Bad("bad EROFS magic")
        self.blkbits = sb[12]
        if not 9 <= self.blkbits <= 16:
            raise _Bad(f"bad block size bits {self.blkbits}")
        self.bs = 1 << self.blkbits
        self.root_nid = struct.unpack_from("<H", sb, 14)[0]
        self.blocks = struct.unpack_from("<I", sb, 36)[0]
        meta_blk = struct.unpack_from("<I", sb, 40)[0]
        self.meta = meta_blk * self.bs
        if self.meta >= self.rg.size:
            raise _Bad("metadata block address beyond the image")
        self.feature_incompat = struct.unpack_from("<I", sb, 80)[0]
        self.compr_algs = struct.unpack_from("<H", sb, 84)[0]
        self.packed_nid = struct.unpack_from("<Q", sb, 96)[0] if sb[96:104] != bytes(8) else None
        self.sb_size = SB_SIZE + sb[13] * 16
        self.lzma_dict = 8 << 20
        if self.feature_incompat & FEAT_COMPR_CFGS:
            self._compr_cfgs()
        self._packed: bytes | None = None
        self._zcache: dict[int, Any] = {}

    def _compr_cfgs(self) -> None:
        """Per-algorithm records after the superblock (le16 size + payload, in algorithm-bit order)."""
        pos = SB_OFF + self.sb_size
        try:
            for alg in range(16):
                if not self.compr_algs & (1 << alg):
                    continue
                size = struct.unpack("<H", self.rg.read(pos, 2))[0]
                if alg == ALG_LZMA and size >= 4:
                    d = struct.unpack("<I", self.rg.read(pos + 2, 4))[0]
                    if 4096 <= d <= (1 << 28):
                        self.lzma_dict = d
                pos += 2 + size
        except _Bad:
            pass

    def packed(self) -> bytes:
        """Content of the packed inode, which holds the fragments (tails, or whole small files)."""
        if self._packed is None:
            if self.packed_nid is None:
                raise _Bad("fragment without a packed inode")
            pino = self.inode(self.packed_nid)
            if pino["size"] > MAX_INMEM:
                raise _Bad("packed inode too large")
            self._packed = b""  # guards against a packed inode that refers to itself
            self._packed = self.read_range(pino, 0, pino["size"])
        return self._packed

    def inode(self, nid: int) -> dict[str, Any]:
        pos = self.meta + nid * INODE_SLOT
        hdr = self.rg.read(pos, INODE_SLOT)
        fmt = struct.unpack_from("<H", hdr, 0)[0]
        version = fmt & 1
        layout = (fmt >> 1) & 7
        icount = struct.unpack_from("<H", hdr, 2)[0]
        mode = struct.unpack_from("<H", hdr, 4)[0]
        if version == 0:
            size = struct.unpack_from("<I", hdr, 8)[0]
            hsz = INODE_SLOT
        else:
            hdr = self.rg.read(pos, 64)
            size = struct.unpack_from("<Q", hdr, 8)[0]
            hsz = 64
        iu = struct.unpack_from("<I", hdr, 16)[0]
        xattr = 0 if icount == 0 else 12 + 4 * (icount - 1)
        return {"nid": nid, "mode": mode, "size": size, "layout": layout, "iu": iu,
                "body": pos + hsz + xattr}

    def read_range(self, ino: dict[str, Any], pos: int, n: int) -> bytes:
        size = ino["size"]
        n = min(n, max(0, size - pos))
        if n <= 0:
            return b""
        layout, iu, bs = ino["layout"], ino["iu"], self.bs
        if layout == LAYOUT_PLAIN:
            return self.rg.read(iu * bs + pos, n)
        if layout == LAYOUT_INLINE:
            full = size - size % bs
            out = bytearray()
            p, remaining = pos, n
            while remaining > 0:
                if p < full:
                    take = min(remaining, full - p)
                    out += self.rg.read(iu * bs + p, take)
                else:
                    take = min(remaining, size - p)
                    out += self.rg.read(ino["body"] + (p - full), take)
                p += take
                remaining -= take
            return bytes(out)
        if layout == LAYOUT_CHUNK:
            fmt16 = iu & 0xFFFF
            indexed = bool(fmt16 & CHUNK_INDEXES)
            cbits = (fmt16 & 0x1F) + self.blkbits
            if cbits > 30:
                raise _Bad("chunk size too large")
            cs = 1 << cbits
            unit = 8 if indexed else 4  # without the index flag a chunk is just its 4-byte block address
            out = bytearray()
            p, remaining = pos, n
            while remaining > 0:
                ci, off = divmod(p, cs)
                take = min(remaining, cs - off)
                idx = self.rg.read(ino["body"] + ci * unit, unit)
                dev = struct.unpack_from("<H", idx, 2)[0] if indexed else 0
                blk = struct.unpack_from("<I", idx, 4 if indexed else 0)[0]
                if dev != 0:
                    raise _Unsupported("chunks on extra devices")
                if blk == 0xFFFFFFFF:
                    out += bytes(take)
                else:
                    out += self.rg.read(blk * bs + off, take)
                p += take
                remaining -= take
            return bytes(out)
        if layout in (LAYOUT_COMP_FULL, LAYOUT_COMP_COMPACT):
            data = self._zcache.get(ino["nid"])
            if data is None:
                data = _zdecode(self, ino)
                self._zcache = {ino["nid"]: data}  # keep only the last file
            return data[pos:pos + n]
        raise _Bad(f"unknown data layout {layout}")

    def file_source(self, ino: dict[str, Any]):
        """A stream for plain files (no copy), else the bytes of the file."""
        if ino["layout"] == LAYOUT_PLAIN and ino["size"] > 0:
            return self.rg.stream(ino["iu"] * self.bs, ino["size"])
        return self.read_range(ino, 0, ino["size"])


class _ZMap:
    """lcluster indexes of one compressed inode: full (8-byte records) or compact (2/4-byte packs)."""

    def __init__(self, fs: _Erofs, ino: dict[str, Any]):
        self.fs = fs
        hpos = (ino["body"] + 7) & ~7
        h = fs.rg.read(hpos, 8)
        self.fragoff = struct.unpack_from("<I", h, 0)[0]
        self.idata_size = struct.unpack_from("<H", h, 2)[0]
        self.advise = struct.unpack_from("<H", h, 4)[0]
        self.algs = (h[6] & 0xF, h[6] >> 4)
        self.lbits = fs.blkbits + (h[7] & 7)
        # the whole file in the packed inode: the 64-bit header is the fragment offset with bit 63 set
        self.whole_fragment = bool(h[7] >> FRAGMENT_INODE_BIT)
        if self.whole_fragment:
            self.fragoff = int.from_bytes(h, "little") ^ (1 << 63)
        self.compact = ino["layout"] == LAYOUT_COMP_COMPACT
        self.size = ino["size"]
        self.lcs = 1 << self.lbits
        self.total = (self.size + self.lcs - 1) >> self.lbits
        if self.total > MAX_LCLUSTERS:
            raise _Bad("too many logical clusters")
        self.ebase = hpos + (8 if self.compact else 16)
        if self.compact:
            if bool(self.advise & ADV_BIG_PCLUSTER_1) != bool(self.advise & ADV_BIG_PCLUSTER_2):
                raise _Bad("compact indexes with mixed big-pcluster flags")
            self.c4init = ((32 - self.ebase % 32) // 4) & 7
            self.c2b = 0
            if self.advise & ADV_COMPACTED_2B and self.c4init < self.total:
                self.c2b = (self.total - self.c4init) // 16 * 16

    def load(self, lcn: int) -> tuple[int, int, int | None, int | None, int, bool, int]:
        """(type, clusterofs, pblk, compressed blocks, delta0, partial ref, next index offset)."""
        if not 0 <= lcn < self.total:
            raise _Bad(f"lcluster {lcn} out of range")
        if self.compact:
            return self._load_compact(lcn)
        pos = self.ebase + lcn * 8
        d = self.fs.rg.read(pos, 8)
        advise, cofs = struct.unpack_from("<HH", d, 0)
        typ = advise & 3
        if typ == LC_NONHEAD:
            d0 = struct.unpack_from("<H", d, 4)[0]
            if d0 & D0_CBLKCNT:
                return typ, self.lcs, None, d0 & ~D0_CBLKCNT, 1, False, pos + 8
            return typ, self.lcs, None, None, d0, False, pos + 8
        if cofs >= self.lcs:
            raise _Bad("cluster offset beyond the logical cluster")
        return typ, cofs, struct.unpack_from("<I", d, 4)[0], None, 0, bool(advise & LI_PARTIAL_REF), pos + 8

    def _load_compact(self, lcn: int):
        if self.lbits > 14:
            raise _Unsupported("compact indexes with logical clusters over 16 KiB")
        pos, shift, rel = self.ebase, 2, lcn
        if rel >= self.c4init:
            pos += self.c4init * 4
            rel -= self.c4init
            if rel < self.c2b:
                shift = 1
            else:
                pos += self.c2b * 2
                rel -= self.c2b
        pos += rel << shift
        if shift == 2:
            vcnt = 2
        elif self.lbits <= 12:
            vcnt = 16
        else:
            raise _Unsupported("2-byte compact indexes with large logical clusters")
        packsz = vcnt << shift
        start = pos - pos % packsz
        pack = self.fs.rg.read(start, packsz)
        lobits = max(self.lbits, 12)
        encodebits = (packsz - 4) * 8 // vcnt
        mask = (1 << lobits) - 1

        def dec(idx: int) -> tuple[int, int]:
            bit = encodebits * idx
            v = int.from_bytes(pack[bit // 8:bit // 8 + 4], "little") >> (bit & 7)
            return v & mask, (v >> lobits) & 3

        i = (pos - start) >> shift
        lo, typ = dec(i)
        big = bool(self.advise & ADV_BIG_PCLUSTER_1)
        nxt = start + packsz
        if typ == LC_NONHEAD:
            if lo & D0_CBLKCNT:
                if not big:
                    raise _Bad("compressed block count without big pclusters")
                return typ, self.lcs, None, lo & ~D0_CBLKCNT, 1, False, nxt
            if i + 1 != vcnt:
                return typ, self.lcs, None, None, lo, False, nxt
            lo2, t2 = dec(i - 1)  # the last slot of a pack stores delta[1]; delta[0] comes from its neighbour
            lo2 = 0 if t2 != LC_NONHEAD else (1 if lo2 & D0_CBLKCNT else lo2)
            return typ, self.lcs, None, None, lo2 + 1, False, nxt
        nblk = 1 if not big else 0
        steps = 0
        while i > 0:
            steps += 1
            if steps > 64:
                raise _Bad("compact index walk does not terminate")
            i -= 1
            lo2, t2 = dec(i)
            if not big:
                if t2 == LC_NONHEAD:
                    i -= lo2
                if i >= 0:
                    nblk += 1
            elif t2 == LC_NONHEAD:
                if lo2 & D0_CBLKCNT:
                    i -= 1
                    nblk += lo2 & ~D0_CBLKCNT
                elif lo2 <= 1:
                    raise _Bad("bad big-pcluster lookback")
                else:
                    i -= lo2 - 2
            else:
                nblk += 1
        return typ, lo, struct.unpack_from("<I", pack, packsz - 4)[0] + nblk, None, 0, False, nxt


def _lz4_partial(src: bytes, limit: int) -> bytes:
    """LZ4 block decoder that stops once ``limit`` bytes are produced (the input may carry padding)."""
    out = bytearray()
    i, n = 0, len(src)
    while i < n and len(out) < limit:
        tok = src[i]
        i += 1
        lit = tok >> 4
        if lit == 15:
            while i < n:
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        out += src[i:i + lit]
        i += lit
        if i >= n or len(out) >= limit:
            break
        if i + 2 > n:
            raise _Bad("truncated LZ4 match offset")
        off = src[i] | src[i + 1] << 8
        i += 2
        ml = (tok & 15) + 4
        if tok & 15 == 15:
            while i < n:
                b = src[i]
                i += 1
                ml += b
                if b != 255:
                    break
        if off == 0 or off > len(out):
            raise _Bad("bad LZ4 match offset")
        start = len(out) - off
        if off >= ml:
            out += out[start:start + ml]
        else:
            for k in range(ml):
                out.append(out[start + k])
    return bytes(out[:limit])


def _strip_padding(raw: bytes) -> bytes:
    return raw[len(raw) - len(raw.lstrip(b"\0")):]


def _decompress(fs: _Erofs, alg: int, raw: bytes, llen: int) -> bytes:
    if alg == ALG_LZ4:
        if not fs.feature_incompat & FEAT_ZERO_PADDING:
            return _lz4_partial(raw, llen)  # legacy layout: data at the start, garbage after it
        src = _strip_padding(raw)
        try:
            import lz4.block
        except ImportError:
            return _lz4_partial(src, llen)
        # a deduplicated (partial-ref) pcluster decodes to more than this extent needs
        for bound in (llen, min(max(llen * 4, len(src) * 255), llen + (4 << 20))):
            try:
                out = lz4.block.decompress(src, uncompressed_size=bound)
                break
            except Exception:  # noqa: BLE001 - lz4.block.LZ4BlockError or a too-small buffer
                out = None
        if out is None:
            out = _lz4_partial(src, llen)
        return out[:llen]
    if alg == ALG_LZMA:
        import lzma
        src = _strip_padding(raw)
        if not src:
            raise _Bad("empty LZMA pcluster")
        props = ~src[0] & 0xFF  # MicroLZMA: the range coder's first (zero) byte carries ~properties
        lc, rest = props % 9, props // 9
        lp, pb = rest % 5, rest // 5
        if pb > 4:
            raise _Bad("bad MicroLZMA properties")
        d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
            # matches never reach further back than the extent itself: a dictionary of that size suffices
            {"id": lzma.FILTER_LZMA1, "dict_size": min(fs.lzma_dict, max(4096, 1 << (llen - 1).bit_length())),
             "lc": lc, "lp": lp, "pb": pb}])
        try:
            return d.decompress(b"\x00" + src[1:], max_length=llen)
        except lzma.LZMAError as ex:
            raise _Bad(f"LZMA: {ex}") from ex
    if alg == ALG_DEFLATE:
        import zlib
        try:
            return zlib.decompressobj(-15).decompress(_strip_padding(raw), llen)
        except zlib.error as ex:
            raise _Bad(f"DEFLATE: {ex}") from ex
    if alg == ALG_ZSTD:
        import io
        import zstandard
        try:
            with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(_strip_padding(raw))) as r:
                return r.read(llen)
        except zstandard.ZstdError as ex:
            raise _Bad(f"zstd: {ex}") from ex
    raise _Unsupported(f"compression algorithm {alg}")


def _zdecode(fs: _Erofs, ino: dict[str, Any]) -> bytes:
    """Whole content of a compressed (z_erofs) regular file."""
    size = ino["size"]
    if size == 0:
        return b""
    zm = _ZMap(fs, ino)
    if zm.whole_fragment:
        data = fs.packed()[zm.fragoff:zm.fragoff + size]
        if len(data) != size:
            raise _Bad("fragment beyond the packed inode")
        return data
    bs = fs.bs
    # extents: (logical start, lcluster type, pblk, compressed bytes, head lcn)
    ext: list[list[Any]] = []
    for lcn in range(zm.total):
        typ, cofs, pblk, cblks, _d0, _partial, _nxt = zm.load(lcn)
        if typ == LC_NONHEAD:
            if ext and ext[-1][4] == lcn - 1 and cblks is not None:
                ext[-1][3] = cblks * bs
            continue
        start = lcn * zm.lcs + cofs
        if start >= size:
            break
        big = (zm.advise & ADV_BIG_PCLUSTER_1) if typ == LC_HEAD1 else (zm.advise & ADV_BIG_PCLUSTER_2)
        ext.append([start, typ, pblk, None if big else zm.lcs, lcn])
    if not ext or ext[0][0] != 0:
        raise _Bad("compressed file does not start with a head lcluster")
    tail_inline = bool(zm.advise & ADV_INLINE_PCLUSTER)
    tail_fragment = bool(zm.advise & ADV_FRAGMENT_PCLUSTER)
    idataoff = zm.load(zm.total - 1)[6] if tail_inline else 0
    out = bytearray()
    for i, (start, typ, pblk, plen, _lcn) in enumerate(ext):
        end = ext[i + 1][0] if i + 1 < len(ext) else size
        llen = end - start
        if llen <= 0:
            continue
        last = i + 1 == len(ext)
        if last and tail_fragment:
            chunk = fs.packed()[zm.fragoff:zm.fragoff + llen]
        else:
            if last and tail_inline:
                raw = fs.rg.read(idataoff, zm.idata_size)
            else:
                if plen is None:  # big pcluster whose size is not recorded: one lcluster
                    plen = zm.lcs
                raw = fs.rg.read(pblk * bs, plen)
            if typ == LC_PLAIN:
                if llen > len(raw):
                    raise _Bad("uncompressed extent longer than its pcluster")
                if zm.advise & ADV_INTERLACED_PCLUSTER:
                    off = start % bs
                    right = min(bs - off, llen)
                    p = len(raw) - (bs - off)
                    if p < 0:
                        raise _Bad("bad interlaced pcluster")
                    chunk = raw[p:p + right] + raw[:llen - right]
                else:
                    chunk = raw[:llen]
            else:
                chunk = _decompress(fs, zm.algs[0] if typ == LC_HEAD1 else zm.algs[1], raw, llen)
        if len(chunk) < llen:
            raise _Bad(f"extent at {start:#x} decoded to {len(chunk)} of {llen} bytes")
        out += chunk[:llen]
    if len(out) != size:
        raise _Bad("compressed extents do not cover the file")
    return bytes(out)


def _dirents(ctx: ExtractContext, data: bytes, bs: int):
    out = []
    for base in range(0, len(data), bs):
        blk = data[base:base + bs]
        if len(blk) < DIRENT:
            continue
        first = struct.unpack_from("<H", blk, 8)[0]
        if first == 0 or first % DIRENT or first > len(blk):
            ctx.warn(f"bad EROFS directory block at {base:#x}")
            continue
        n = first // DIRENT
        offs = [struct.unpack_from("<H", blk, i * DIRENT + 8)[0] for i in range(n)]
        for i in range(n):
            nid = struct.unpack_from("<Q", blk, i * DIRENT)[0]
            start = offs[i]
            end = offs[i + 1] if i + 1 < n else len(blk)
            if start > end or end > len(blk):
                ctx.warn("bad EROFS directory name offsets")
                continue
            name = blk[start:end].split(b"\0", 1)[0]
            out.append((name, nid))
    return out


def _degraded(ctx: ExtractContext, rel: str, mode: int | None, ex: Exception) -> None:
    what = UNSUPPORTED if isinstance(ex, _Unsupported) else CORRUPT
    ctx.warn(f"{rel}: {ex}")
    ctx.add_other(rel, what, mode=mode)


def _emit(ctx: ExtractContext, fs: _Erofs) -> None:
    stack: list[tuple[int, str, int]] = [(fs.root_nid, "", 0)]
    seen_dirs: set[int] = set()
    while stack:
        ctx.check()
        nid, rel, depth = stack.pop()
        if depth > MAX_DEPTH:
            ctx.warn(f"directory nesting too deep at {rel}")
            continue
        try:
            ino = fs.inode(nid)
        except _Bad as ex:
            ctx.warn(f"nid {nid}: {ex}")
            continue
        mode = ino["mode"]
        kind = stat.S_IFMT(mode)
        if kind == stat.S_IFDIR:
            if nid in seen_dirs:
                ctx.warn(f"directory loop at nid {nid} ({rel or '/'})")
                continue
            seen_dirs.add(nid)
            if rel:
                ctx.add_dir(rel, mode=mode)
            try:
                if ino["size"] > MAX_DIR_BYTES:
                    raise _Bad("directory too large")
                data = fs.read_range(ino, 0, ino["size"])
            except (_Bad, _Unsupported) as ex:
                if rel:
                    _degraded(ctx, rel, mode, ex)
                else:
                    ctx.warn(f"root directory: {ex}")
                continue
            children = []
            for name, cnid in _dirents(ctx, data, fs.bs):
                if not name or name in (b".", b"..") or b"/" in name:
                    continue
                nm = name.decode("utf-8", "surrogateescape")
                children.append((cnid, f"{rel}/{nm}" if rel else nm, depth + 1))
            stack.extend(reversed(children))
            continue
        if not rel:
            continue
        try:
            if kind == stat.S_IFLNK:
                tgt = fs.read_range(ino, 0, min(ino["size"], MAX_LINK))
                ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode)
            elif kind == stat.S_IFREG:
                if ino["size"] > ctx.limits.max_file_bytes:
                    raise _Bad("file exceeds the size limit")
                if ino["size"] > MAX_INMEM and ino["layout"] != LAYOUT_PLAIN:
                    raise _Bad("file too large to assemble in memory")
                ctx.add_file(rel, fs.file_source(ino), length=ino["size"], mode=mode)
            elif kind in (stat.S_IFCHR, stat.S_IFBLK):
                ctx.add_other(rel, "device", mode=mode)
            elif kind == stat.S_IFIFO:
                ctx.add_other(rel, "fifo", mode=mode)
            elif kind == stat.S_IFSOCK:
                ctx.add_other(rel, "socket", mode=mode)
            else:
                ctx.add_other(rel, "unknown", mode=mode)
        except (_Bad, _Unsupported) as ex:
            _degraded(ctx, rel, mode, ex)


class Erofs(Handler):
    name = "erofs"
    fmt = "erofs"
    magics = [(SB_OFF, EROFS_MAGIC)]
    is_filesystem = True
    carvable = False
    priority = 60

    def probe(self, f, offset, size):
        if offset + SB_OFF + SB_SIZE > size:
            return None
        try:
            fs = _Erofs(f, offset, size)
            ino = fs.inode(fs.root_nid)
        except _Bad:
            return None
        if stat.S_IFMT(ino["mode"]) != stat.S_IFDIR:
            return None
        return self.match(offset, None, blkbits=fs.blkbits)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            try:
                fs = _Erofs(f, offset, end)
                ctx.meta.update({"block_size": fs.bs, "root_nid": fs.root_nid, "blocks": fs.blocks,
                                 "feature_incompat": fs.feature_incompat})
                _emit(ctx, fs)
            except (_Bad, _Unsupported) as ex:
                raise NotThisFormat(str(ex)) from ex


HANDLERS = [Erofs]
