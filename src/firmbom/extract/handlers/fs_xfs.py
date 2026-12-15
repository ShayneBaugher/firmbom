"""XFS (read-only), v4 and v5 (CRC) on-disk formats, internal log, single data device.

Layout from the XFS Algorithms & Data Structures document (https://mirror.math.princeton.edu/pub/kernel/linux/utils/
fs/xfs/docs/xfs_filesystem_structure.pdf, also docs.kernel.org/filesystems/xfs/): everything is big endian. The
superblock "XFSB" sits at the start of each allocation group (AG); inodes are found arithmetically from their number
(AG number, AG block and slot are bit fields of it, widths from ``sb_agblklog`` / ``sb_inopblog``), so no inode b-tree
is read. A data fork is local (short-form directory, inline symlink), a packed extent list, or a b-tree of extents
("BMAP" / "BMA3" blocks). Directories are read from their data blocks (below the 32 GiB "leaf" offset): block format
(``XD2B``/``XDB3``) and data blocks (``XD2D``/``XDD3``) hold the entries, leaf and node formats only add hash indexes
that are not needed to list names. Remote symlinks carry a 56-byte ``XSLM`` header per block on v5.

Not read: realtime volumes, external logs, directory v1 (pre-1996), and attributes. CRCs of metadata other than the
superblock are not checked (the structures are bounds-checked and the inode number stored in v3 inodes must match).
"""

from __future__ import annotations

import stat
import struct
from pathlib import Path
from typing import Any, Iterator

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from . import _fsio
from .fs_util import Reader, crc32c, decode_name

MAGIC = b"XFSB"
SB_CRC_OFF = 224
MAX_DIR_BYTES = 64 << 20
MAX_EXTENTS = 1 << 22
MAX_SYMLINK = 1025
MAX_DEPTH = 256
DATA_SPACE = 1 << 35  # directory data blocks live below byte offset 32 GiB of the directory's file space
INCOMPAT_FTYPE, INCOMPAT_NREXT64, INCOMPAT_BIGTIME = 0x1, 0x20, 0x8
KNOWN_INCOMPAT = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100
DIR_MAGICS = {b"XD2B": (16, True), b"XDB3": (64, True), b"XD2D": (16, False), b"XDD3": (64, False)}


class _Bad(Exception):
    """Corrupt or out-of-bounds structure inside an otherwise plausible file system."""


def _sb_ok(sb: bytes) -> dict[str, Any] | None:
    """Validate a superblock sector; return its fields or None."""
    if len(sb) < 208 or sb[:4] != MAGIC:
        return None
    (bs, dblocks) = struct.unpack_from(">IQ", sb, 4)
    rootino = struct.unpack_from(">Q", sb, 56)[0]
    agblocks, agcount = struct.unpack_from(">II", sb, 84)
    ver, sectsize, inodesize, inopblock = struct.unpack_from(">HHHH", sb, 100)
    blocklog, sectlog, inodelog, inopblog, agblklog = sb[120:125]
    dirblklog = sb[192]
    if ver & 0xF not in (4, 5) or not (512 <= bs <= 65536) or bs != 1 << blocklog:
        return None
    if sectsize != 1 << sectlog or not (512 <= sectsize <= bs):
        return None
    if inodesize != 1 << inodelog or not (256 <= inodesize <= 2048) or inodesize > bs:
        return None
    if inopblock != bs // inodesize or inopblog != blocklog - inodelog or dirblklog > 8:
        return None
    if agblocks == 0 or agcount == 0 or agblocks >= 1 << 32 or agblklog != (agblocks - 1).bit_length():
        return None
    if dblocks == 0 or dblocks > agcount * agblocks or dblocks <= (agcount - 1) * agblocks:
        return None
    if rootino == 0 or rootino >> (agblklog + inopblog) >= agcount:
        return None
    f2 = struct.unpack_from(">I", sb, 200)[0]
    out = {"bs": bs, "dblocks": dblocks, "rootino": rootino, "agblocks": agblocks, "agcount": agcount,
           "v5": ver & 0xF == 5, "sectsize": sectsize, "inodesize": inodesize, "inopblog": inopblog,
           "agblklog": agblklog, "dirblklog": dirblklog, "features2": f2, "incompat": 0,
           "label": sb[108:120].split(b"\0", 1)[0].decode("latin-1"), "uuid": sb[32:48].hex(),
           "rblocks": struct.unpack_from(">Q", sb, 16)[0], "logstart": struct.unpack_from(">Q", sb, 48)[0]}
    if out["v5"]:
        if len(sb) < 232:
            return None
        out["incompat"] = struct.unpack_from(">I", sb, 216)[0]
        out["crc_ok"] = _sb_crc(sb, sectsize)
    else:
        if not ver & 0x2000:
            return None  # directory v1: not supported
        out["crc_ok"] = True
    out["ftype"] = bool(out["incompat"] & INCOMPAT_FTYPE) if out["v5"] else bool(f2 & 0x200)
    return out


def _sb_crc(sb: bytes, sectsize: int) -> bool:
    if len(sb) < sectsize:
        return False
    s = bytearray(sb[:sectsize])
    want = struct.unpack_from("<I", s, SB_CRC_OFF)[0]
    s[SB_CRC_OFF:SB_CRC_OFF + 4] = bytes(4)
    return crc32c(bytes(s)) == want


class _Xfs(Reader):
    def __init__(self, f: Any, base: int, end: int):
        super().__init__(f, base, end, _Bad)
        sb = _sb_ok(self.read(0, 512) if self.limit >= 512 else b"")
        if sb is None:
            raise _Bad("not an XFS superblock")
        if sb["sectsize"] > 512:
            sb2 = _sb_ok(self.read(0, sb["sectsize"]))
            sb = sb2 or sb
        self.sb = sb
        for k in ("bs", "agblocks", "agcount", "agblklog", "inopblog", "inodesize", "v5", "ftype", "dirblklog",
                  "rootino"):
            setattr(self, k, sb[k])
        self.dirblksize = self.bs << self.dirblklog
        self.nrext64 = bool(sb["incompat"] & INCOMPAT_NREXT64)

    # --- addressing
    def fsb_off(self, fsb: int) -> int:
        agno, agbno = fsb >> self.agblklog, fsb & ((1 << self.agblklog) - 1)
        if agno >= self.agcount or agbno >= self.agblocks:
            raise _Bad(f"block {fsb:#x} outside the allocation groups")
        return (agno * self.agblocks + agbno) * self.bs

    def inode_pos(self, ino: int) -> int:
        agno = ino >> (self.agblklog + self.inopblog)
        agbno = (ino >> self.inopblog) & ((1 << self.agblklog) - 1)
        slot = ino & ((1 << self.inopblog) - 1)
        if agno >= self.agcount or agbno >= self.agblocks:
            raise _Bad(f"inode {ino} outside the allocation groups")
        return (agno * self.agblocks + agbno) * self.bs + slot * self.sb["inodesize"]

    def inode(self, ino: int) -> dict[str, Any]:
        isz = self.sb["inodesize"]
        raw = self.read(self.inode_pos(ino), isz)
        if raw[:2] != b"IN":
            raise _Bad(f"inode {ino}: bad magic")
        mode, version, fmt = struct.unpack_from(">HBB", raw, 2)
        if version not in (1, 2, 3):
            raise _Bad(f"inode {ino}: version {version}")
        core = 176 if version == 3 else 100
        if version == 3 and struct.unpack_from(">Q", raw, 152)[0] != ino:
            raise _Bad(f"inode {ino}: stored inode number differs")
        size = struct.unpack_from(">q", raw, 56)[0]
        forkoff = raw[82]
        dsize = forkoff * 8 if forkoff else isz - core
        if dsize < 0 or core + dsize > isz or size < 0:
            raise _Bad(f"inode {ino}: bad fork size")
        if self.nrext64 and version == 3:
            nextents = struct.unpack_from(">Q", raw, 24)[0]
        else:
            nextents = struct.unpack_from(">I", raw, 76)[0]
        flags2 = struct.unpack_from(">Q", raw, 120)[0] if version == 3 else 0
        mt_sec, mt_ns = struct.unpack_from(">II", raw, 40)
        if flags2 & 0x8 and version == 3:  # bigtime: 64-bit nanoseconds since 1901
            mt_sec = struct.unpack_from(">Q", raw, 40)[0] // 1_000_000_000 - 2147483648
        return {"ino": ino, "mode": mode, "fmt": fmt, "size": size, "nextents": nextents,
                "fork": raw[core:core + dsize], "mtime": mt_sec, "flags": struct.unpack_from(">H", raw, 90)[0]}

    # --- extents
    @staticmethod
    def _rec(raw: bytes) -> tuple[int, int, int, bool]:
        hi, lo = struct.unpack(">QQ", raw)
        v = (hi << 64) | lo
        return (v >> 73) & ((1 << 54) - 1), (v >> 21) & ((1 << 52) - 1), v & ((1 << 21) - 1), bool(v >> 127)

    def extents(self, ino: dict[str, Any]) -> list[tuple[int, int, int, bool]]:
        """(file block, fs block, count, unwritten) of an extents / btree format inode, in file order."""
        fork = ino["fork"]
        out: list[tuple[int, int, int, bool]] = []
        if ino["fmt"] == 2:
            n = min(ino["nextents"], len(fork) // 16)
            if ino["nextents"] > len(fork) // 16:
                raise _Bad("extent count larger than the inode fork")
            return [self._rec(fork[i * 16:i * 16 + 16]) for i in range(n)]
        if ino["fmt"] != 3:
            raise _Bad(f"data fork format {ino['fmt']} has no extents")
        if len(fork) < 4:
            raise _Bad("short b-tree root")
        level, nrec = struct.unpack_from(">HH", fork, 0)
        maxrecs = (len(fork) - 4) // 16
        if nrec > maxrecs or level == 0 or level > 8:
            raise _Bad("bad b-tree root")
        blk = struct.unpack_from(">Q", fork, 4 + maxrecs * 8)[0]
        for _ in range(level):  # walk down the leftmost pointers to the first leaf
            raw = self.read(self.fsb_off(blk), self.bs)
            hdr = 72 if raw[:4] == b"BMA3" else 24
            if raw[:4] not in (b"BMAP", b"BMA3"):
                raise _Bad("bad extent b-tree block")
            lvl, n = struct.unpack_from(">HH", raw, 4)
            if lvl == 0:
                break
            mx = (self.bs - hdr) // 16
            if n == 0 or n > mx:
                raise _Bad("bad b-tree node")
            blk = struct.unpack_from(">Q", raw, hdr + mx * 8)[0]
        seen: set[int] = set()
        while True:  # leaves chained left to right
            if blk in seen:
                raise _Bad("extent b-tree sibling chain loops")
            seen.add(blk)
            raw = self.read(self.fsb_off(blk), self.bs)
            if raw[:4] not in (b"BMAP", b"BMA3"):
                raise _Bad("bad extent b-tree leaf")
            hdr = 72 if raw[:4] == b"BMA3" else 24
            lvl, n = struct.unpack_from(">HH", raw, 4)
            if lvl != 0 or n > (self.bs - hdr) // 16:
                raise _Bad("bad extent b-tree leaf")
            for i in range(n):
                out.append(self._rec(raw[hdr + 16 * i:hdr + 16 * i + 16]))
            if len(out) > MAX_EXTENTS:
                raise _Bad("too many extents")
            blk = struct.unpack_from(">Q", raw, 16)[0]
            if blk == 0xFFFFFFFFFFFFFFFF:
                return out

    def data(self, ino: dict[str, Any], ctx: ExtractContext | None = None, name: str = "") -> Iterator[bytes]:
        """File bytes: holes and unwritten extents read as zeros; cut at the inode size."""
        size = ino["size"]
        try:
            exts = self.extents(ino)
            pos = 0  # file block
            for off, fsb, cnt, unwritten in sorted(exts):
                if pos * self.bs >= size:
                    return
                if off > pos:
                    yield from self._zeros(min((off - pos) * self.bs, size - pos * self.bs))
                    pos = off
                if off < pos:
                    cnt -= pos - off
                    fsb += pos - off
                    if cnt <= 0:
                        continue
                want = min(cnt * self.bs, size - pos * self.bs)
                if unwritten:
                    yield from self._zeros(want)
                else:
                    start = self.fsb_off(fsb)
                    done = 0
                    while done < want:
                        k = min(1 << 20, want - done)
                        yield self.read(start + done, k)
                        done += k
                pos += cnt
            if pos * self.bs < size:
                yield from self._zeros(size - pos * self.bs)
        except _Bad as ex:
            if ctx is not None:
                ctx.warn(f"{name}: data truncated: {ex}")

    @staticmethod
    def _zeros(n: int) -> Iterator[bytes]:
        while n > 0:
            k = min(n, 1 << 20)
            yield bytes(k)
            n -= k

    def read_all(self, ino: dict[str, Any], limit: int) -> bytes:
        if ino["size"] > limit:
            raise _Bad(f"size {ino['size']} over limit")
        if ino["fmt"] == 1:
            return ino["fork"][:ino["size"]]
        out = []
        for off, fsb, cnt, _u in sorted(self.extents(ino)):
            out.append(self.read(self.fsb_off(fsb), cnt * self.bs))
            if sum(map(len, out)) > limit + self.bs * 4:
                raise _Bad("over limit")
        return b"".join(out)

    def link_target(self, ino: dict[str, Any]) -> bytes:
        if ino["fmt"] == 1:
            return ino["fork"][:ino["size"]]
        if ino["size"] > MAX_SYMLINK:
            raise _Bad("symlink too long")
        out = b""
        for off, fsb, cnt, _u in sorted(self.extents(ino)):
            for i in range(cnt):
                blk = self.read(self.fsb_off(fsb + i), self.bs)
                if self.v5:
                    if blk[:4] != b"XSLM":
                        raise _Bad("bad remote symlink block")
                    nbytes = struct.unpack_from(">I", blk, 8)[0]
                    out += blk[56:56 + min(nbytes, self.bs - 56)]
                else:
                    out += blk
        return out[:ino["size"]]

    # --- directories
    def entries(self, ino: dict[str, Any]) -> Iterator[tuple[bytes, int]]:
        if ino["fmt"] == 1:
            yield from self._shortform(ino["fork"][:ino["size"]])
            return
        if ino["fmt"] not in (2, 3):
            raise _Bad("directory with an unsupported fork format")
        blocks: dict[int, int] = {}  # logical dir block -> fs block
        limit_blocks = MAX_DIR_BYTES // self.bs
        for off, fsb, cnt, _u in self.extents(ino):
            if off * self.bs >= DATA_SPACE:
                continue
            for i in range(min(cnt, DATA_SPACE // self.bs - off)):
                blocks[off + i] = fsb + i
                if len(blocks) > limit_blocks:
                    raise _Bad("directory too large")
        k = 1 << self.dirblklog
        for d in sorted({lb >> self.dirblklog for lb in blocks}):
            parts = []
            for j in range(k):
                fsb = blocks.get(d * k + j)
                if fsb is None:
                    break
                parts.append(self.read(self.fsb_off(fsb), self.bs))
            else:
                yield from self._data_block(b"".join(parts))
                continue
            raise _Bad("directory block with a hole")

    def _shortform(self, raw: bytes) -> Iterator[tuple[bytes, int]]:
        if len(raw) < 2:
            raise _Bad("short-form directory too small")
        count, i8 = raw[0], raw[1]
        isz = 8 if i8 else 4
        pos = 2 + isz
        for _ in range(count):
            if pos >= len(raw):
                raise _Bad("short-form directory truncated")
            nl = raw[pos]
            pos += 3
            name = raw[pos:pos + nl]
            pos += nl + (1 if self.ftype else 0)
            if pos + isz > len(raw):
                raise _Bad("short-form directory truncated")
            yield name, int.from_bytes(raw[pos:pos + isz], "big")
            pos += isz

    def _data_block(self, blk: bytes) -> Iterator[tuple[bytes, int]]:
        spec = DIR_MAGICS.get(blk[:4])
        if spec is None:
            raise _Bad(f"directory block with magic {blk[:4]!r}")
        pos, is_block = spec
        end = len(blk)
        if is_block:
            count = struct.unpack_from(">I", blk, end - 8)[0]
            end -= 8 + 8 * count
            if end < pos:
                raise _Bad("bad block-directory tail")
        while pos + 8 <= end:
            if blk[pos:pos + 2] == b"\xff\xff":
                ln = struct.unpack_from(">H", blk, pos + 2)[0]
                if ln < 8 or ln % 8 or pos + ln > end:
                    raise _Bad("bad free-space entry in a directory")
                pos += ln
                continue
            nl = blk[pos + 8]
            esz = (8 + 1 + nl + (1 if self.ftype else 0) + 2 + 7) & ~7
            if pos + esz > end:
                raise _Bad("directory entry runs past the block")
            yield blk[pos + 9:pos + 9 + nl], struct.unpack_from(">Q", blk, pos)[0]
            pos += esz


def _emit(ctx: ExtractContext, fs: _Xfs) -> None:
    root = fs.inode(fs.rootino)
    if stat.S_IFMT(root["mode"]) != stat.S_IFDIR:
        raise _Bad("root inode is not a directory")
    stack: list[tuple[dict[str, Any], str, int]] = [(root, "", 0)]
    dirs_seen: set[int] = set()
    while stack:
        ctx.check()
        ino, rel, depth = stack.pop()
        mode = ino["mode"]
        kind = stat.S_IFMT(mode)
        meta = {"mtime": ino["mtime"]}
        if kind == stat.S_IFDIR:
            if ino["ino"] in dirs_seen or depth > MAX_DEPTH:
                ctx.warn(f"directory loop or nesting too deep at {rel or '/'}")
                continue
            dirs_seen.add(ino["ino"])
            if rel:
                ctx.add_dir(rel, mode=mode & 0o7777)
            try:
                kids = list(fs.entries(ino))
            except _Bad as ex:
                ctx.warn(f"directory {rel or '/'}: {ex}")
                continue
            children = []
            for name, cino in kids:
                if not name or b"/" in name or b"\0" in name or name in (b".", b".."):
                    continue
                nm = decode_name(name)
                try:
                    child = fs.inode(cino)
                except _Bad as ex:
                    ctx.warn(f"{rel}/{nm}: {ex}")
                    continue
                children.append((child, f"{rel}/{nm}" if rel else nm, depth + 1))
            stack.extend(reversed(children))
            continue
        if kind == stat.S_IFLNK:
            try:
                tgt = fs.link_target(ino)
            except _Bad as ex:
                ctx.warn(f"symlink {rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode & 0o7777)
                continue
            ctx.add_symlink(rel, tgt.split(b"\0", 1)[0], mode=mode & 0o7777, meta=meta)
        elif kind == stat.S_IFREG:
            if ino["flags"] & 0x1:
                ctx.warn(f"{rel}: realtime file, data is on the realtime device; not extracted")
                ctx.add_other(rel, "realtime", mode=mode & 0o7777)
                continue
            _fsio.add_stream(ctx, rel, ino["size"], fs.data(ino, ctx, rel), mode=mode & 0o7777, meta=meta)
        else:
            what = {stat.S_IFCHR: "device", stat.S_IFBLK: "device", stat.S_IFIFO: "fifo",
                    stat.S_IFSOCK: "socket"}.get(kind, "unknown")
            ctx.add_other(rel, what, mode=mode & 0o7777)


class Xfs(Handler):
    name = "xfs"
    fmt = "xfs"
    magics = [(0, MAGIC)]
    is_filesystem = True
    priority = 53

    def probe(self, f, offset, size):
        sb = read_at(f, offset, 4096)
        info = _sb_ok(sb[:512])
        if info is None:
            return None
        if info["sectsize"] > 512:
            info = _sb_ok(sb[:info["sectsize"]]) or info
        if size - offset < 4 * info["sectsize"] + info["inodesize"]:
            return None
        sect = info["sectsize"]
        agi = read_at(f, offset + 2 * sect, 12)
        if agi[:4] != b"XAGI" or struct.unpack_from(">I", agi, 8)[0] != 0:
            return None  # secondary superblock copy (AG number is not 0) or damaged AG header
        if read_at(f, offset + sect, 4) != b"XAGF":
            return None
        total = info["dblocks"] * info["bs"]
        return self.match(offset, total if total <= size - offset else None, version=5 if info["v5"] else 4,
                          crc_ok=info["crc_ok"])

    def extract(self, src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match) -> None:
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            try:
                fs = _Xfs(f, offset, end)
            except _Bad as ex:
                raise NotThisFormat(str(ex)) from ex
            sb = fs.sb
            ctx.meta.update({"label": sb["label"], "uuid": sb["uuid"], "block_size": fs.bs, "xfs_version": 5 if fs.v5 else 4,
                             "ag_count": fs.agcount, "inode_size": sb["inodesize"]})
            if not sb["crc_ok"]:
                ctx.warn("xfs: superblock CRC does not match; reading anyway")
            if sb["incompat"] & ~KNOWN_INCOMPAT:
                ctx.warn(f"xfs: unknown incompatible feature bits {sb['incompat'] & ~KNOWN_INCOMPAT:#x}")
            if sb["rblocks"]:
                ctx.warn("xfs: realtime volume present; realtime file data is not read")
            if sb["dblocks"] * fs.bs > end - offset:
                ctx.warn("xfs: image is shorter than the file system it describes")
            try:
                _emit(ctx, fs)
            except (_Bad, OSError, struct.error) as ex:
                if not ctx.entries:
                    raise NotThisFormat(f"xfs: {ex}") from ex
                ctx.warn(f"xfs tree truncated: {ex}")


HANDLERS = [Xfs]
