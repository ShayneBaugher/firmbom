"""F2FS (Flash-Friendly File System: Android /data, many eMMC/UFS embedded products).

Little endian, 4 KiB blocks. The superblock (magic 0xF2F52010) sits 1024 bytes in. The newer of the two
checkpoint packs (header and footer carry the same version) gives the NAT bitmap, and its first summary block the
NAT journal: node id -> block address comes from the journal, else from the NAT block the bitmap selects (two
copies of every NAT block alternate). An inode is a node block: mode, size, flags, 923 address slots (fewer with
extra attributes or inline xattrs), five node ids (two direct nodes, two indirect, one double indirect). Small
files and symlinks are stored inline, small directories as inline dentries; other directories are dentry blocks
(214 entries, bitmap + 11-byte records + 8-byte name slots). Holes read as zeros. Compressed files (F2FS_COMPR_FL
with the extra-attribute fields i_compress_algorithm / i_log_cluster_size) are decoded cluster by cluster (LZ4, LZO,
Zstandard; LZO-RLE streams that use its run tokens are reported): a cluster is COMPRESS_ADDR followed by the blocks of
a 24-byte ``compress_data`` header and the stream, and must decode to exactly one cluster; the inode and every
address block then hold whole clusters only (layout of fs/f2fs/f2fs.h in the Linux kernel, checked against
``sload.f2fs -c`` images). Encrypted inodes are reported, not decoded; the node checksum is not verified.
"""

from __future__ import annotations

import stat
import struct
from pathlib import Path
from typing import Any, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from . import _fsio

SB_OFF = 0x400
MAGIC = 0xF2F52010
MAGIC_B = struct.pack("<I", MAGIC)
BLK = 4096
DEF_ADDRS = 923
ADDRS_PER_BLOCK = 1018
NIDS_PER_BLOCK = 1018
NAT_ENTRIES = 455
NODE_FOOTER = 4072
INLINE_XATTR, INLINE_DATA, INLINE_DENTRY, EXTRA_ATTR = 0x01, 0x02, 0x04, 0x20
FADVISE_ENCRYPT = 0x04
F2FS_COMPR_FL = 0x4
FEAT_FLEXIBLE_INLINE_XATTR = 0x40
CP_COMPACT_SUM, CP_LARGE_NAT_BITMAP = 0x4, 0x400
NEW_ADDR, COMPRESS_ADDR = 0xFFFFFFFF, 0xFFFFFFFE
NR_DENTRY = 214
DENTRY_OFF, FNAME_OFF = 30, 2384
MAX_DIR_BLOCKS = 1 << 16
MAX_SYMLINK = 4096
MAX_DEPTH = 512
ZERO_RUN = 1 << 20


COMPRESS_HEADER = 24  # struct compress_data: clen, chksum, reserved[4]
COMPRESS_NAMES = {0: "lzo", 1: "lz4", 2: "zstd", 3: "lzo-rle"}


class _Bad(Exception):
    """Corrupt or out-of-bounds structure inside an otherwise plausible filesystem."""


def decompress_cluster(alg: int, data: bytes, size: int) -> bytes:
    """One compressed cluster (LZO, LZ4, Zstandard, LZO-RLE) to its ``size`` bytes. LZO-RLE streams that use the
    run-length tokens fail the LZO decoder and are reported."""
    try:
        if alg == 1:
            import lz4.block
            return lz4.block.decompress(data, uncompressed_size=size)
        if alg == 2:
            import zstandard
            return zstandard.ZstdDecompressor().decompress(data, max_output_size=size)
        if alg == 0:
            from lzallright import LZOCompressor
            return LZOCompressor().decompress(data, output_size_hint=size)
        if alg == 3:  # the kernel's lzo-rle: LZO1X plus a zero-run token the plain decoder cannot read
            from .fs10_lzorle import LzoError, decompress as lzorle
            try:
                out = lzorle(data, size)
            except LzoError as ex:
                raise _Bad(f"lzo-rle cluster does not decode: {ex}") from ex
            if len(out) != size:
                raise _Bad("lzo-rle cluster has the wrong length")
            return out
    except ImportError as ex:
        raise _Bad(f"no {COMPRESS_NAMES.get(alg, alg)} decoder available") from ex
    except Exception as ex:  # noqa: BLE001 - corrupt stream, any decoder's own error type
        raise _Bad(f"{COMPRESS_NAMES.get(alg, alg)} cluster does not decode: {type(ex).__name__}") from ex
    raise _Bad(f"unknown compression algorithm {alg}")


class _F2fs:
    def __init__(self, f: Any, base: int, end: int):
        self.f, self.base = f, base
        self.limit = max(0, end - base)
        sb = read_at(f, base + SB_OFF, 3072)
        if len(sb) < 2300 or sb[:4] != MAGIC_B:
            raise _Bad("no f2fs superblock")
        u32 = lambda o: struct.unpack_from("<I", sb, o)[0]  # noqa: E731
        if u32(16) != 12:
            raise _Bad(f"unsupported block size 2^{u32(16)}")
        self.lbps = u32(20)
        if not 1 <= self.lbps <= 16:
            raise _Bad("bad blocks per segment")
        self.bps = 1 << self.lbps
        self.block_count = struct.unpack_from("<Q", sb, 36)[0]
        self.cp_blk, self.sit_blk, self.nat_blk, self.main_blk = u32(76), u32(80), u32(84), u32(92)
        self.root_ino = u32(96)
        self.cp_payload = u32(1664)
        self.feature = u32(2180)
        self.volume = sb[124:124 + 512].decode("utf-16-le", "replace").split("\0", 1)[0]
        self.uuid = sb[108:124]
        if not 0 < self.root_ino < 1 << 24 or self.cp_blk == 0 or self.nat_blk == 0:
            raise _Bad("bad f2fs geometry")
        if self.block_count == 0:
            raise _Bad("empty f2fs")
        self._nodes: dict[int, bytes] = {}
        self._pick_checkpoint()

    def blk(self, n: int) -> bytes:
        pos = n * BLK
        if n < 0 or pos + BLK > self.limit:
            raise _Bad(f"block {n} is outside the image")
        self.f.seek(self.base + pos)
        data = self.f.read(BLK)
        if len(data) != BLK:
            raise _Bad("short read")
        return data

    def _pick_checkpoint(self) -> None:
        best = None
        for pack in (self.cp_blk, self.cp_blk + self.bps):
            try:
                hdr = self.blk(pack)
                ver = struct.unpack_from("<Q", hdr, 0)[0]
                total = struct.unpack_from("<I", hdr, 136)[0]
                if not 2 <= total <= self.bps:
                    continue
                if struct.unpack_from("<Q", self.blk(pack + total - 1), 0)[0] != ver:
                    continue
            except _Bad:
                continue
            if best is None or ver > best[0]:
                best = (ver, pack, hdr)
        if best is None:
            raise _Bad("no valid checkpoint")
        self.cp_ver, self.cp_pack, hdr = best
        self.cp_flags = struct.unpack_from("<I", hdr, 132)[0]
        start_sum = struct.unpack_from("<I", hdr, 140)[0]
        sit_bytes, nat_bytes = struct.unpack_from("<II", hdr, 156)
        if self.cp_flags & CP_LARGE_NAT_BITMAP:
            off = 192 + 4
        elif self.cp_payload > 0:
            off = 192
        else:
            off = 192 + sit_bytes
        self.nat_bitmap = hdr[off: off + min(nat_bytes, BLK - off)] if off < BLK else b""
        self.journal: dict[int, int] = {}
        try:
            sm = self.blk(self.cp_pack + start_sum)
            jr = sm[:504] if self.cp_flags & CP_COMPACT_SUM else sm[3584:3584 + 504]
            n = min(struct.unpack_from("<H", jr, 0)[0], 38)
            for i in range(n):
                nid, _ver, _ino, addr = struct.unpack_from("<IBII", jr, 2 + 13 * i)
                self.journal[nid] = addr
        except _Bad:
            pass

    def nat_addr(self, nid: int) -> int:
        if nid in self.journal:
            return self.journal[nid]
        block_off = nid // NAT_ENTRIES
        seg_off = block_off >> self.lbps
        blk = self.nat_blk + (seg_off << (self.lbps + 1)) + (block_off & (self.bps - 1))
        byte, bit = block_off >> 3, 7 - (block_off & 7)
        if byte < len(self.nat_bitmap) and self.nat_bitmap[byte] >> bit & 1:
            blk += self.bps
        raw = self.blk(blk)
        _ver, _ino, addr = struct.unpack_from("<BII", raw, (nid % NAT_ENTRIES) * 9)
        return addr

    def node(self, nid: int) -> bytes:
        cached = self._nodes.get(nid)
        if cached is not None:
            return cached
        addr = self.nat_addr(nid)
        if addr == 0 or addr == NEW_ADDR:
            raise _Bad(f"node {nid} is not allocated")
        raw = self.blk(addr)
        if struct.unpack_from("<I", raw, NODE_FOOTER)[0] != nid:
            raise _Bad(f"node {nid} footer names another node")
        if len(self._nodes) > 256:
            self._nodes.clear()
        self._nodes[nid] = raw
        return raw

    def inode(self, nid: int) -> dict[str, Any]:
        raw = self.node(nid)
        mode, advise, inline = struct.unpack_from("<HBB", raw, 0)
        size = struct.unpack_from("<Q", raw, 16)[0]
        mtime = struct.unpack_from("<Q", raw, 48)[0]
        flags = struct.unpack_from("<I", raw, 80)[0]
        if struct.unpack_from("<I", raw, NODE_FOOTER + 4)[0] != nid:
            raise _Bad(f"node {nid} is not an inode")
        extra = 0
        xattr = 0
        if inline & EXTRA_ATTR:
            extra = struct.unpack_from("<H", raw, 360)[0]
            if extra % 4 or extra > 1024:
                raise _Bad("bad extra attribute size")
        if inline & INLINE_XATTR:
            xattr = 50
            if self.feature & FEAT_FLEXIBLE_INLINE_XATTR and inline & EXTRA_ATTR:
                xattr = struct.unpack_from("<H", raw, 362)[0]
                if xattr > 200:
                    raise _Bad("bad inline xattr size")
        naddrs = DEF_ADDRS - extra // 4 - xattr
        if naddrs < 2:
            raise _Bad("no room for addresses in the inode")
        base = 360 + extra
        nids = list(struct.unpack_from("<5I", raw, 4052))
        ino = {"nid": nid, "mode": mode, "advise": advise, "inline": inline, "size": size, "mtime": mtime,
               "flags": flags, "naddrs": naddrs, "base": base, "nids": nids, "raw": raw, "compress": None}
        if flags & F2FS_COMPR_FL and inline & EXTRA_ATTR and extra >= 36:
            alg, logc, cflag = struct.unpack_from("<BBH", raw, 392)
            if 2 <= logc <= 8:
                ino["compress"] = {"algorithm": alg, "log_cluster": logc, "flag": cflag}
                cs = 1 << logc  # a compressed file keeps whole clusters in every address block
                ino["api"], ino["apb"] = naddrs // cs * cs, ADDRS_PER_BLOCK // cs * cs
        return ino

    # -- data mapping
    def _runs(self, nid: int, want: int) -> Iterator[tuple[int, int]]:
        """A direct node: up to 1018 block addresses."""
        if nid == 0:
            yield 0, want
            return
        raw = self.node(nid)
        for a in struct.unpack_from(f"<{ADDRS_PER_BLOCK}I", raw, 0)[:want]:
            yield a, 1
    def runs(self, ino: dict[str, Any], nblk: int) -> Iterator[tuple[int, int]]:
        n = 0
        apb = ino.get("apb", ADDRS_PER_BLOCK)
        take = min(ino.get("api", ino["naddrs"]), nblk)
        for a in struct.unpack_from(f"<{ino['naddrs']}I", ino["raw"], ino["base"])[:take]:
            yield a, 1
        n = take
        spans = [(0, 0, apb), (1, 0, apb), (2, 1, NIDS_PER_BLOCK * apb), (3, 1, NIDS_PER_BLOCK * apb),
                 (4, 2, NIDS_PER_BLOCK ** 2 * apb)]
        for slot, level, span in spans:
            if n >= nblk:
                return
            want = min(span, nblk - n)
            if level == 0:
                yield from self._runs(ino["nids"][slot], want)
            else:
                yield from self._runs_ind(ino["nids"][slot], level, want, apb)
            n += want

    def _runs_ind(self, nid: int, level: int, want: int, apb: int = ADDRS_PER_BLOCK) -> Iterator[tuple[int, int]]:
        """Indirect node: ``level`` 1 holds direct node ids, 2 holds indirect node ids."""
        if nid == 0:
            yield 0, want
            return
        raw = self.node(nid)
        per = apb if level == 1 else NIDS_PER_BLOCK * apb
        for child in struct.unpack_from(f"<{NIDS_PER_BLOCK}I", raw, 0):
            if want <= 0:
                return
            take = min(per, want)
            if level == 1:
                yield from self._runs(child, take)
            else:
                yield from self._runs_ind(child, 1, take, apb)
            want -= take

    def inline_data(self, ino: dict[str, Any]) -> bytes:
        start = ino["base"] + 4
        room = 4 * (ino["naddrs"] - 1)
        return ino["raw"][start: start + min(ino["size"], room)]

    def cluster_data(self, ino: dict[str, Any]) -> Iterator[bytes]:
        """Decoded clusters of a compressed file, one ``cluster_size * 4096`` byte chunk each (the last may be
        short). A compressed cluster is marked by COMPRESS_ADDR in its first slot, followed by the blocks that hold
        ``struct compress_data`` (24-byte header with the compressed length, then the stream); any other cluster
        is stored as plain blocks. A cluster whose decoded length differs from the cluster size is rejected."""
        comp = ino["compress"]
        csize = 1 << comp["log_cluster"]
        nblk = -(-ino["size"] // BLK)
        slots: list[int] = []

        def flat() -> Iterator[int]:
            for a, run in self.runs(ino, -(-nblk // csize) * csize):
                if a == 0 and run > 1:
                    yield from [0] * run
                else:
                    yield a

        for a in flat():
            slots.append(a)
            if len(slots) < csize:
                continue
            yield self._cluster(slots, comp, csize)
            slots = []
        if slots:
            yield self._cluster(slots + [0] * (csize - len(slots)), comp, csize)

    def _cluster(self, slots: list[int], comp: dict[str, int], csize: int) -> bytes:
        if slots[0] != COMPRESS_ADDR:
            return b"".join(bytes(BLK) if a in (0, NEW_ADDR, COMPRESS_ADDR) else self.blk(a) for a in slots)
        raw = b"".join(self.blk(a) for a in slots[1:] if a not in (0, NEW_ADDR, COMPRESS_ADDR))
        if len(raw) < COMPRESS_HEADER:
            raise _Bad("compressed cluster has no header")
        clen = struct.unpack_from("<I", raw, 0)[0]
        if clen == 0 or COMPRESS_HEADER + clen > len(raw):
            raise _Bad("compressed cluster length is outside its blocks")
        out = decompress_cluster(comp["algorithm"], raw[COMPRESS_HEADER:COMPRESS_HEADER + clen], csize * BLK)
        if len(out) != csize * BLK:
            raise _Bad(f"compressed cluster decodes to {len(out)} bytes, not {csize * BLK}")
        return out

    def data(self, ino: dict[str, Any], ctx: ExtractContext, name: str) -> Iterator[bytes]:
        left = ino["size"]
        if ino["compress"]:
            try:
                for chunk in self.cluster_data(ino):
                    if left <= 0:
                        return
                    yield chunk[:left]
                    left -= len(chunk)
            except _Bad as ex:
                ctx.warn(f"{name}: data truncated: {ex}")
            return
        try:
            for addr, run in self.runs(ino, -(-left // BLK)):
                if left <= 0:
                    return
                if addr in (0, NEW_ADDR):
                    z = min(run * BLK, left)
                    left -= z
                    while z > 0:
                        k = min(z, ZERO_RUN)
                        yield bytes(k)
                        z -= k
                    continue
                if addr == COMPRESS_ADDR:
                    raise _Bad("compressed cluster")
                yield self.blk(addr)[: min(BLK, left)]
                left -= BLK
        except _Bad as ex:
            ctx.warn(f"{name}: data truncated: {ex}")

    def read_small(self, ino: dict[str, Any], limit: int) -> bytes:
        if ino["size"] > limit:
            raise _Bad("too large")
        if ino["inline"] & INLINE_DATA:
            return self.inline_data(ino)
        out, left = [], ino["size"]
        for addr, run in self.runs(ino, -(-left // BLK)):
            if left <= 0:
                break
            out.append(bytes(min(run * BLK, left)) if addr in (0, NEW_ADDR) else self.blk(addr)[: min(BLK, left)])
            left -= BLK * run
        return b"".join(out)[: ino["size"]]

    # -- directories
    @staticmethod
    def _dentries(buf: bytes, bitmap_off: int, nr: int, dent_off: int, fname_off: int) -> Iterator[tuple[int, int, bytes]]:
        i = 0
        while i < nr:
            if not buf[bitmap_off + (i >> 3)] >> (i & 7) & 1:
                i += 1
                continue
            _h, ino, nlen, ftype = struct.unpack_from("<IIHB", buf, dent_off + i * 11)
            slots = max(1, (nlen + 7) // 8)
            if nlen and fname_off + (i + slots) * 8 <= len(buf):
                yield ino, ftype, buf[fname_off + i * 8: fname_off + i * 8 + nlen]
            i += slots

    def listdir(self, ino: dict[str, Any]) -> Iterator[tuple[int, int, bytes]]:
        if ino["inline"] & INLINE_DENTRY:
            room = 4 * (ino["naddrs"] - 1)
            nr = room * 8 // (19 * 8 + 1)
            bm = (nr + 7) // 8
            reserved = room - (19 * nr + bm)
            start = ino["base"] + 4
            buf = ino["raw"][start: start + room]
            yield from self._dentries(buf, 0, nr, bm + reserved, bm + reserved + 11 * nr)
            return
        nblk = -(-ino["size"] // BLK)
        if nblk > MAX_DIR_BLOCKS:
            raise _Bad("directory too large")
        for addr, run in self.runs(ino, nblk):
            if addr in (0, NEW_ADDR, COMPRESS_ADDR) or run != 1:
                continue
            yield from self._dentries(self.blk(addr), 0, NR_DENTRY, DENTRY_OFF, FNAME_OFF)


def _decode(b: bytes) -> str:
    return b.decode("utf-8", "surrogateescape")


def _emit(ctx: ExtractContext, fs: _F2fs) -> None:
    stack: list[tuple[int, str, int]] = [(fs.root_ino, "", 0)]
    seen: set[int] = set()
    while stack:
        ctx.check()
        nid, rel, depth = stack.pop()
        try:
            ino = fs.inode(nid)
        except _Bad as ex:
            ctx.warn(f"{rel or '/'}: {ex}")
            continue
        mode = ino["mode"]
        kind = stat.S_IFMT(mode)
        meta = {"mtime": ino["mtime"]}
        if kind == stat.S_IFDIR:
            if nid in seen or depth > MAX_DEPTH:
                ctx.warn(f"directory loop or nesting too deep at {rel or '/'}")
                continue
            seen.add(nid)
            if rel:
                ctx.add_dir(rel, mode=mode & 0o7777)
            if ino["advise"] & FADVISE_ENCRYPT:
                ctx.warn(f"directory {rel or '/'} is encrypted; names and contents are not read")
                continue
            try:
                kids = list(fs.listdir(ino))
            except _Bad as ex:
                ctx.warn(f"directory {rel or '/'}: {ex}")
                continue
            children = []
            for cino, _t, name in kids:
                if b"/" in name or b"\0" in name or name in (b".", b".."):
                    continue
                nm = _decode(name)
                children.append((cino, f"{rel}/{nm}" if rel else nm, depth + 1))
            stack.extend(reversed(children))
            continue
        if not rel:
            continue
        if ino["advise"] & FADVISE_ENCRYPT:
            ctx.warn(f"{rel}: encrypted; not read")
            ctx.add_other(rel, "encrypted", mode=mode & 0o7777)
            continue
        if kind in (stat.S_IFREG, stat.S_IFLNK) and ino["flags"] & F2FS_COMPR_FL and not ino["compress"]:
            ctx.warn(f"{rel}: F2FS-compressed file without readable compression attributes; not decoded")
            ctx.add_other(rel, "unsupported-compression", mode=mode & 0o7777)
            continue
        if kind == stat.S_IFLNK:
            try:
                tgt = fs.read_small(ino, MAX_SYMLINK)
            except _Bad as ex:
                ctx.warn(f"symlink {rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode & 0o7777)
                continue
            ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode & 0o7777, meta=meta)
        elif kind == stat.S_IFREG:
            if ino["inline"] & INLINE_DATA:
                ctx.add_file(rel, fs.inline_data(ino), mode=mode & 0o7777, meta=meta)
            else:
                _fsio.add_stream(ctx, rel, ino["size"], fs.data(ino, ctx, rel), mode=mode & 0o7777, meta=meta)
        else:
            what = {stat.S_IFCHR: "device", stat.S_IFBLK: "device", stat.S_IFIFO: "fifo",
                    stat.S_IFSOCK: "socket"}.get(kind, "unknown")
            ctx.add_other(rel, what, mode=mode & 0o7777)


class F2fs(Handler):
    name = "f2fs"
    fmt = "f2fs"
    magics = [(SB_OFF, MAGIC_B)]
    is_filesystem = True
    priority = 52

    def probe(self, f, offset, size):
        try:
            fs = _F2fs(f, offset, size)
            fs.inode(fs.root_ino)
        except (_Bad, struct.error):
            return None
        length = fs.block_count * BLK
        return self.match(offset, length if 0 < length <= size - offset else None)

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            try:
                fs = _F2fs(f, offset, end)
            except _Bad as ex:
                raise NotThisFormat(str(ex)) from ex
            ctx.meta.update({"volume_name": fs.volume, "uuid": fs.uuid.hex(), "checkpoint_version": fs.cp_ver,
                             "features": fs.feature})
            try:
                _emit(ctx, fs)
            except (_Bad, OSError, struct.error) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"f2fs: {ex}") from ex
                ctx.warn(f"f2fs tree truncated: {ex}")


HANDLERS = [F2fs]
