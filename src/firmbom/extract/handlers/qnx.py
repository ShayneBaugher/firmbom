"""QNX formats: IFS (mkifs image filesystem, optional startup header) and QNX6 (Power-Safe) filesystem.

IFS: an optional startup header (signature 0x00ff7eeb) followed by the startup code and an ``imagefs`` image.
zlib, LZO and UCL (NRV2B, see ``extract/ucl.py``) compressed image blocks are decoded.
Directory entries carry type-specific bodies: file (offset, size, path), dir (path), symlink
(sym_offset, sym_size, path, target) and device (dev, rdev, path).

QNX6: superblock magic 0x68191122 at 0x2000 (or 0); data blocks are numbered from the end of the
superblock area (superblock + 0x1000). Inode file is a block tree of 128-byte inodes (1-based numbers,
root 1): size u64 @0, mode u16 @32, block pointers u32[16] @36, tree levels u8 @100. Directories hold
32-byte entries; names over 27 bytes are stored in the Longfile tree (one block each, u16 length + name).
Layout as in the Linux qnx6 driver; checked against a real QNX 6.5 image.
"""

from __future__ import annotations

import functools
import re
import stat
import struct
import zlib
from pathlib import Path
from typing import Any

from ..base import ExtractContext, Handler, LimitExceeded, Match, NotThisFormat, Window, read_at
from ..ucl import nrv2b_decompress

try:  # optional: some IFS images use LZO-compressed blocks
    from lzallright import LZOCompressor
except ImportError:  # pragma: no cover - depends on the environment
    LZOCompressor = None  # type: ignore[assignment,misc]

STARTUP_SIG = b"\xeb\x7e\xff\x00"
STARTUP_SIG_BE = b"\x00\xff\x7e\xeb"  # 0x00ff7eeb in a big-endian target's byte order (image_scan reads it natively)
STARTUP_SIGS = (STARTUP_SIG, STARTUP_SIG_BE)
IMAGEFS_SIG = b"imagefs"
STARTUP_MIN = 64
FLAGS1_BIGENDIAN = 0x02
FLAGS1_COMPRESS_MASK = 0x1C
COMP_NONE, COMP_ZLIB, COMP_LZO, COMP_UCL = 0, 0x04, 0x08, 0x0C
COMP_NAMES = {COMP_NONE: "none", COMP_ZLIB: "zlib", COMP_LZO: "lzo", COMP_UCL: "ucl"}
IMAGE_FLAG_BIGENDIAN = 0x01
IMAGE_HDR_MIN = 88  # imagefs header up to mountflags; mountpoint follows
DIR_ENTRY_MIN = 24

QNX6_LE = b"\x22\x11\x19\x68"  # 0x68191122 stored little endian
QNX6_BE = b"\x68\x19\x11\x22"  # 0x68191122 stored big endian
QNX6_SB_OFF = 0x2000
QNX6_INODE_SIZE = 128
QNX_BOOT_LOADER = re.compile(rb"QNX v?(\d+(?:\.\d+)+[a-z]?) Boot ?Loader")
QNX6_ROOT_INO = 1
QNX6_INODE_TREE_OFF = 72  # superblock: Inodes root node (then Bitmap, Longfile, Unknown; 80 bytes each)
QNX6_LONGFILE_TREE_OFF = 72 + 2 * 80
QNX6_SB_AREA = 0x1000  # data block 0 starts this far after the superblock
QNX6_NOPTR = 0xFFFFFFFF
QNX6_NAME_MAX = 27
QNX6_DIRENT = 32

MAX_STARTUP = 64 << 20
MAX_DIR_BYTES = 16 << 20
MAX_INMEM = 256 << 20
MAX_SYMLINK = 4096
MAX_TREE_DEPTH = 256


class _Bad(Exception):
    """Corrupt or out-of-bounds structure inside an otherwise plausible container."""


class _Unsupported(Exception):
    """Valid structure that uses a feature this module does not decode."""


class _Region:
    """Bounds-checked reads relative to ``start`` inside an open file, ending at absolute ``end``."""

    def __init__(self, f: Any, start: int, end: int):
        self.f = f
        self.start = start
        self.end = end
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


def _guard(fn):
    """Structural errors that escape a handler's own checks become NotThisFormat (never raw errors)."""

    @functools.wraps(fn)
    def wrapper(self, src, offset, length, ctx, m):
        try:
            return fn(self, src, offset, length, ctx, m)
        except (_Bad, _Unsupported) as ex:
            raise NotThisFormat(str(ex)) from ex

    return wrapper


def _cstr(b: bytes) -> bytes:
    return b.split(b"\0", 1)[0]


def _decode(b: bytes) -> str:
    return b.decode("utf-8", "surrogateescape")


# --------------------------------------------------------------------------- IFS

def _parse_startup(b: bytes) -> dict[str, Any] | None:
    """The startup header's fields. The signature is in the target's byte order: a big-endian one counts only
    with the header's big-endian flag set, which mkifs sets for every big-endian target."""
    if len(b) < STARTUP_MIN or b[:4] not in STARTUP_SIGS:
        return None
    flags1 = b[6]
    if b[:4] == STARTUP_SIG_BE and not flags1 & FLAGS1_BIGENDIAN:
        return None
    e = ">" if flags1 & FLAGS1_BIGENDIAN else "<"
    version = struct.unpack_from(e + "H", b, 4)[0]
    header_size, machine = struct.unpack_from(e + "HH", b, 8)
    startup_size, stored_size = struct.unpack_from(e + "II", b, 32)
    return {
        "endian": e,
        "flags1": flags1,
        "version": version,
        "header_size": header_size,
        "machine": machine,
        "startup_size": startup_size,
        "stored_size": stored_size,
        "compress": flags1 & FLAGS1_COMPRESS_MASK,
    }


def _lzo_block(chunk: bytes) -> bytes:
    if LZOCompressor is None:
        raise _Unsupported("lzallright is not installed")
    hint = max(1 << 16, len(chunk) * 4)
    for _ in range(6):
        try:
            return LZOCompressor().decompress(chunk, output_size_hint=hint)
        except Exception:  # noqa: BLE001 - wrong size hint or corrupt block
            hint *= 4
    raise _Bad("LZO block did not decode")


MAX_BLOCK_OUT = 1 << 20  # one imagefs block's output (the UCL path uses the same cap)


def _inflate_block(chunk: bytes) -> bytes:
    """zlib.decompress(chunk), but a block that inflates past MAX_BLOCK_OUT is an error instead of an allocation of
    up to ~64 MiB per 64 KiB block."""
    d = zlib.decompressobj()
    data = d.decompress(chunk, MAX_BLOCK_OUT)
    if d.unconsumed_tail:
        raise ValueError(f"zlib block inflates past {MAX_BLOCK_OUT} bytes")
    data += d.flush()
    if not d.eof:
        raise zlib.error("incomplete or truncated stream")
    return data


def _decompress_image(ctx: ExtractContext, rg: _Region, start: int, comp: int) -> tuple[Path, int]:
    """Decode the length-prefixed (big-endian u16) blocks of a compressed imagefs into a temp file."""
    out = ctx.tempdir() / "imagefs.bin"
    pos = start
    total = 0
    limit = ctx.limits.max_container_bytes
    with open(out, "wb") as o:
        while True:
            ctx.check()
            if pos + 2 > rg.size:
                ctx.warn("compressed imagefs ends without a terminator block")
                break
            blen = struct.unpack(">H", rg.read(pos, 2))[0]
            pos += 2
            if blen == 0:
                break
            if pos + blen > rg.size:
                ctx.warn("truncated compressed imagefs block")
                break
            chunk = rg.read(pos, blen)
            pos += blen
            try:
                if comp == COMP_ZLIB:
                    data = _inflate_block(chunk)
                elif comp == COMP_UCL:
                    data = nrv2b_decompress(chunk, max_out=1 << 20)
                else:
                    data = _lzo_block(chunk)
            except Exception as ex:  # noqa: BLE001 - keep what decoded before the bad block
                ctx.warn(f"compressed imagefs block at {pos:#x} did not decode: {ex}")
                break
            total += len(data)
            if total > limit:
                raise LimitExceeded("decompressed imagefs exceeds the container budget")
            o.write(data)
    return out, total


def _ifs_file(ctx: ExtractContext, img: _Region, rel: str, off: int, size: int, mode: int | None) -> None:
    if size > ctx.limits.max_file_bytes:
        ctx.warn(f"{rel}: file of {size} bytes exceeds the size limit")
        ctx.add_other(rel, "too-large", mode=mode)
        return
    try:
        src = img.stream(off, size)
    except _Bad as ex:
        ctx.warn(f"{rel}: {ex}")
        ctx.add_other(rel, "truncated", mode=mode)
        return
    ctx.add_file(rel, src, length=size, mode=mode)


def _ifs_entries(ctx: ExtractContext, img: _Region, dir_offset: int, e: str) -> list[dict[str, Any]]:
    recs: list[dict[str, Any]] = []
    pos = dir_offset
    while True:
        ctx.check()
        if pos + 2 > img.size:
            ctx.warn("imagefs directory runs past the end of the image")
            break
        esz = struct.unpack(e + "H", img.read(pos, 2))[0]
        if esz == 0:
            break
        if esz < DIR_ENTRY_MIN or pos + esz > img.size:
            ctx.warn(f"bad imagefs directory entry size {esz} at {pos:#x}")
            break
        ent = img.read(pos, esz)
        pos += esz
        try:
            rec = _parse_ifs_entry(ent, e)
        except (_Bad, struct.error) as ex:
            ctx.warn(f"skipped imagefs entry: {ex}")
            continue
        recs.append(rec)
    return recs


def _parse_ifs_entry(ent: bytes, e: str) -> dict[str, Any]:
    ino, mode, gid, uid, mtime = struct.unpack_from(e + "IIIII", ent, 4)
    body = ent[DIR_ENTRY_MIN:]
    kind_bits = stat.S_IFMT(mode & 0xFFFF)
    rec: dict[str, Any] = {"ino": ino, "mode": mode, "uid": uid, "gid": gid, "mtime": mtime}
    if kind_bits == stat.S_IFREG:
        off, size = struct.unpack_from(e + "II", body, 0)
        rec.update(kind="file", off=off, size=size, path=_decode(_cstr(body[8:])))
    elif kind_bits == stat.S_IFDIR:
        rec.update(kind="dir", path=_decode(_cstr(body)))
    elif kind_bits == stat.S_IFLNK:
        sym_off, sym_size = struct.unpack_from(e + "HH", body, 0)
        path_b = _cstr(body[4:])
        target = None
        if 28 <= sym_off and sym_off + sym_size <= len(ent) and sym_size > 0:
            target = _cstr(ent[sym_off:sym_off + sym_size])
        if target is None:
            rest = body[4 + len(path_b) + 1:]
            target = _cstr(rest)
        rec.update(kind="symlink", path=_decode(path_b), target=_decode(target))
    elif kind_bits in (stat.S_IFCHR, stat.S_IFBLK):
        rec.update(kind="other", what="device", path=_decode(_cstr(body[8:])))
    elif kind_bits in (stat.S_IFIFO, stat.S_IFSOCK):
        rec.update(kind="other", what="fifo" if kind_bits == stat.S_IFIFO else "socket",
                   path=_decode(_cstr(body)))
    else:
        rec.update(kind="other", what="unknown", path=_decode(_cstr(body)))
    return rec


def _extract_image(ctx: ExtractContext, f: Any, start: int, end: int, base_meta: dict[str, Any]) -> None:
    rg = _Region(f, start, end)
    if rg.size < IMAGE_HDR_MIN or rg.read(0, 7) != IMAGEFS_SIG:
        raise NotThisFormat("no imagefs header")
    hdr = rg.read(0, min(rg.size, 256))
    flags = hdr[7]
    e = ">" if flags & IMAGE_FLAG_BIGENDIAN else "<"
    image_size, hdr_dir_size, dir_offset = struct.unpack_from(e + "III", hdr, 8)
    boot_ino = list(struct.unpack_from(e + "IIII", hdr, 20))
    script_ino = struct.unpack_from(e + "I", hdr, 36)[0]
    mountflags = struct.unpack_from(e + "I", hdr, 84)[0]
    mountpoint = _decode(_cstr(hdr[IMAGE_HDR_MIN:256]))
    if image_size > rg.size:
        ctx.warn(f"imagefs size {image_size:#x} exceeds the data ({rg.size:#x} bytes); truncated")
        image_size = rg.size
    if not (IMAGE_HDR_MIN <= dir_offset < image_size):
        raise NotThisFormat("bad imagefs directory offset")
    ctx.meta.update(base_meta)
    ctx.meta.update({
        "mountpoint": mountpoint,
        "flags": flags,
        "endianness": "big" if e == ">" else "little",
        "mountflags": mountflags,
        "image_size": image_size,
        "dir_size": hdr_dir_size,
        "boot_ino": boot_ino,
        "script_ino": script_ino,
    })
    img = _Region(f, start, start + image_size)
    recs = _ifs_entries(ctx, img, dir_offset, e)
    for r in recs:
        rel, kind, mode = r["path"], r["kind"], r["mode"]
        if kind == "file":
            _ifs_file(ctx, img, rel, r["off"], r["size"], mode)
        elif kind == "dir":
            ctx.add_dir(rel, mode=mode)
        elif kind == "symlink":
            ctx.add_symlink(rel, r["target"], mode=mode)
        else:
            ctx.add_other(rel, r["what"], mode=mode)
    if script_ino:
        script = next((r for r in recs if r["kind"] == "file" and r["ino"] == script_ino), None)
        if script is None:
            ctx.warn(f"boot script inode {script_ino} is not a regular file")
        else:
            ctx.meta["script_path"] = script["path"]
            _ifs_file(ctx, img, ".script", script["off"], script["size"], None)


class QnxIfs(Handler):
    name = "qnx-ifs"
    fmt = "qnx-ifs"
    magics = [(0, STARTUP_SIG), (0, STARTUP_SIG_BE), (0, IMAGEFS_SIG)]
    is_filesystem = True
    priority = 60

    def probe(self, f, offset, size):
        head = read_at(f, offset, 128)
        if head[:4] in STARTUP_SIGS:
            st = _parse_startup(head)
            if st is None or st["startup_size"] < STARTUP_MIN or offset + st["startup_size"] + 8 > size:
                return None
            if st["compress"] not in (COMP_NONE, COMP_ZLIB, COMP_LZO, COMP_UCL):
                return None
            if st["compress"] == COMP_NONE:
                if read_at(f, offset + st["startup_size"], 7) != IMAGEFS_SIG:
                    return None
            # stored_size covers startup + (compressed) image; with it, magics that happen to occur
            # inside compressed blocks cannot cut the image short when carving.
            stored = st["stored_size"]
            length = stored if st["startup_size"] < stored <= size - offset else None
            return self.match(offset, length, startup=True)
        if head[:7] == IMAGEFS_SIG and len(head) >= IMAGE_HDR_MIN:
            e = ">" if head[7] & IMAGE_FLAG_BIGENDIAN else "<"
            image_size, _hdr_dir, dir_offset = struct.unpack_from(e + "III", head, 8)
            if not (IMAGE_HDR_MIN <= dir_offset < image_size) or offset + image_size > size:
                return None
            ent = read_at(f, offset + dir_offset, DIR_ENTRY_MIN)
            if len(ent) < DIR_ENTRY_MIN:
                return None
            esz = struct.unpack_from(e + "H", ent, 0)[0]
            if esz < DIR_ENTRY_MIN or dir_offset + esz > image_size:
                return None
            return self.match(offset, image_size, startup=False)
        return None

    @_guard
    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            rg = _Region(f, offset, end)
            head = rg.read(0, min(rg.size, 128))
            if head[:4] not in STARTUP_SIGS:
                _extract_image(ctx, f, offset, end, {"startup": False})
                return
            st = _parse_startup(head)
            if st is None or st["startup_size"] > min(rg.size, MAX_STARTUP):
                raise NotThisFormat("bad startup header")
            ssz = st["startup_size"]
            comp = st["compress"]
            base_meta = {
                "startup": True,
                "machine": st["machine"],
                "startup_version": st["version"],
                "startup_size": ssz,
                "compression": COMP_NAMES.get(comp, "unknown"),
            }
            ctx.add_file("startup.bin", rg.read(0, ssz))
            if comp not in (COMP_NONE, COMP_ZLIB, COMP_LZO, COMP_UCL):
                ctx.meta.update(base_meta)
                ctx.warn(f"unknown imagefs compression flags {comp:#x}; startup code only")
                return
            if comp == COMP_NONE:
                _extract_image(ctx, f, offset + ssz, end, base_meta)
                return
            tmp, total = _decompress_image(ctx, rg, ssz, comp)
            if total == 0:
                ctx.meta.update(base_meta)
                ctx.warn("compressed imagefs decoded to no data")
                return
            with open(tmp, "rb") as tf:
                _extract_image(ctx, tf, 0, total, base_meta)


# -------------------------------------------------------------------------- QNX6

def _qnx6_sb_rel(f: Any, offset: int, end: int) -> int | None:
    for rel in (QNX6_SB_OFF, 0):
        if offset + rel + 4 > end:
            continue
        magic = read_at(f, offset + rel, 4)
        if magic in (QNX6_LE, QNX6_BE):
            return rel
    return None


def _root_node(buf: bytes, off: int, e: str) -> tuple[int, tuple[int, ...], int]:
    """struct qnx6_root_node: u64 size, u32 ptr[16], u8 levels, u8 mode, u8 spare[6] (80 bytes)."""
    size = struct.unpack_from(e + "Q", buf, off)[0]
    ptrs = struct.unpack_from(e + "16I", buf, off + 8)
    levels = buf[off + 72]
    return size, ptrs, levels


class _Qnx6:
    """Layout as in the Linux qnx6 driver: block numbers count from the end of the superblock area
    (superblock offset + 0x1000); inode numbers are 1-based; unused pointers are 0xffffffff."""

    def __init__(self, f: Any, start: int, end: int, sb_rel: int):
        self.rg = _Region(f, start, end)
        sb = self.rg.read(sb_rel, 512)
        if sb[:4] == QNX6_LE:
            self.e = "<"
        elif sb[:4] == QNX6_BE:
            self.e = ">"
        else:
            raise _Bad("no QNX6 magic")
        self.bs = struct.unpack_from(self.e + "I", sb, 48)[0]
        if self.bs < 512 or self.bs > 65536 or self.bs & (self.bs - 1):
            raise _Bad(f"bad QNX6 block size {self.bs}")
        self.num_inodes = struct.unpack_from(self.e + "I", sb, 52)[0]
        self.num_blocks = struct.unpack_from(self.e + "I", sb, 60)[0]
        self.base = sb_rel + QNX6_SB_AREA
        self.p = self.bs // 4
        self._icache: dict[int, tuple[int, ...]] = {}
        self.inodes = _root_node(sb, QNX6_INODE_TREE_OFF, self.e)
        self.longfile = _root_node(sb, QNX6_LONGFILE_TREE_OFF, self.e)
        if self.inodes[2] > 5 or self.longfile[2] > 5:
            raise _Bad("QNX6 tree too deep")
        self.inode_count = self.inodes[0] // QNX6_INODE_SIZE

    def _blk(self, blk: int, o: int, n: int) -> bytes:
        return self.rg.read(self.base + blk * self.bs + o, n)

    def _indirect(self, blk: int) -> tuple[int, ...]:
        ent = self._icache.get(blk)
        if ent is None:
            if len(self._icache) > 4096:
                self._icache.clear()
            ent = struct.unpack(self.e + f"{self.p}I", self._blk(blk, 0, self.bs))
            self._icache[blk] = ent
        return ent

    def _ptr(self, ptrs: tuple[int, ...], levels: int, b: int) -> int | None:
        span = self.p ** levels
        i, idx = divmod(b, span)
        if i >= 16:
            raise _Bad("block index beyond the tree")
        blk = ptrs[i]
        for d in range(levels, 0, -1):
            if blk == QNX6_NOPTR:
                return None
            sub = self.p ** (d - 1)
            ci, idx = divmod(idx, sub)
            blk = self._indirect(blk)[ci]
        return None if blk == QNX6_NOPTR else blk

    def read_tree(self, root: tuple[int, tuple[int, ...], int], pos: int, n: int) -> bytes:
        """Read ``n`` bytes at ``pos``; physically contiguous blocks are read in one go."""
        _size, ptrs, levels = root
        out = bytearray()
        while len(out) < n:
            b, o = divmod(pos + len(out), self.bs)
            blk = self._ptr(ptrs, levels, b)
            if blk is None:
                take = min(self.bs - o, n - len(out))
                out += bytes(take)
                continue
            run = 1
            want = o + (n - len(out))
            while run * self.bs < want and run < 4096:
                nxt = self._ptr(ptrs, levels, b + run)
                if nxt != blk + run:
                    break
                run += 1
            take = min(run * self.bs - o, n - len(out))
            out += self._blk(blk, o, take)
        return bytes(out)

    def inode(self, n: int) -> dict[str, Any]:
        if n <= 0 or n > self.inode_count:
            raise _Bad(f"inode {n} is outside the inode table")
        raw = self.read_tree(self.inodes, (n - 1) * QNX6_INODE_SIZE, QNX6_INODE_SIZE)
        size = struct.unpack_from(self.e + "Q", raw, 0)[0]
        mode = struct.unpack_from(self.e + "H", raw, 32)[0]
        ptrs = struct.unpack_from(self.e + "16I", raw, 36)
        return {"size": size, "mode": mode, "tree": (size, ptrs, raw[100])}

    def long_name(self, idx: int) -> bytes:
        """Names over 27 bytes live in the Longfile tree, one block each: u16 length + name."""
        raw = self.read_tree(self.longfile, idx * self.bs, min(self.bs, 512 + 2))
        ln = struct.unpack_from(self.e + "H", raw, 0)[0]
        if not 0 < ln <= 510:
            raise _Bad(f"bad long name length {ln}")
        return raw[2:2 + ln]


def _qnx6_emit(ctx: ExtractContext, fs: _Qnx6) -> None:
    stack: list[tuple[int, str, int]] = [(QNX6_ROOT_INO, "", 0)]
    seen_dirs: set[int] = set()
    while stack:
        ctx.check()
        ino_n, rel, depth = stack.pop()
        if depth > MAX_TREE_DEPTH:
            ctx.warn(f"directory nesting too deep at {rel}")
            continue
        try:
            node = fs.inode(ino_n)
        except _Bad as ex:
            ctx.warn(f"inode {ino_n}: {ex}")
            continue
        mode = node["mode"]
        kind = stat.S_IFMT(mode)
        if kind == stat.S_IFDIR:
            if ino_n in seen_dirs:
                ctx.warn(f"directory loop at inode {ino_n} ({rel or '/'})")
                continue
            seen_dirs.add(ino_n)
            if rel:
                ctx.add_dir(rel, mode=mode)
            if node["size"] > MAX_DIR_BYTES:
                ctx.warn(f"directory {rel or '/'} too large; not listed")
                continue
            try:
                data = fs.read_tree(node["tree"], 0, node["size"])
            except _Bad as ex:
                ctx.warn(f"directory {rel or '/'}: {ex}")
                continue
            children = []
            for off in range(0, len(data) - QNX6_DIRENT + 1, QNX6_DIRENT):
                cino, nlen = struct.unpack_from(fs.e + "IB", data, off)
                if cino == 0 or nlen == 0:
                    continue
                if nlen <= QNX6_NAME_MAX:
                    name = data[off + 5: off + 5 + nlen]
                else:
                    try:
                        name = fs.long_name(struct.unpack_from(fs.e + "I", data, off + 8)[0])
                    except _Bad as ex:
                        ctx.warn(f"skipped QNX6 entry with an unreadable long name: {ex}")
                        continue
                if b"/" in name or name in (b".", b".."):
                    continue
                nm = _decode(name)
                children.append((cino, f"{rel}/{nm}" if rel else nm, depth + 1))
            stack.extend(reversed(children))
            continue
        if not rel:
            continue
        if kind == stat.S_IFLNK:
            try:
                tgt = fs.read_tree(node["tree"], 0, min(node["size"], MAX_SYMLINK))
            except _Bad as ex:
                ctx.warn(f"symlink {rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode)
                continue
            ctx.add_symlink(rel, _cstr(tgt), mode=mode)
        elif kind == stat.S_IFREG:
            if node["size"] > MAX_INMEM:
                ctx.warn(f"{rel}: file of {node['size']} bytes not extracted (in-memory limit)")
                ctx.add_other(rel, "too-large", mode=mode)
                continue
            try:
                data = fs.read_tree(node["tree"], 0, node["size"])
            except _Bad as ex:
                ctx.warn(f"{rel}: {ex}")
                ctx.add_other(rel, "truncated", mode=mode)
                continue
            ctx.add_file(rel, data, mode=mode)
        else:
            ctx.add_other(rel, "device" if kind in (stat.S_IFCHR, stat.S_IFBLK) else "fifo", mode=mode)


class Qnx6(Handler):
    name = "qnx6"
    fmt = "qnx6"
    magics = [(QNX6_SB_OFF, QNX6_LE), (QNX6_SB_OFF, QNX6_BE), (0, QNX6_LE), (0, QNX6_BE)]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        rel = _qnx6_sb_rel(f, offset, size)
        if rel is None:
            return None
        try:
            fs = _Qnx6(f, offset, size, rel)
            node = fs.inode(QNX6_ROOT_INO)
        except _Bad:
            return None
        if stat.S_IFMT(node["mode"]) != stat.S_IFDIR:
            return None
        return self.match(offset, None, sb_rel=rel)

    @_guard
    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            rel = _qnx6_sb_rel(f, offset, end)
            if rel is None:
                raise NotThisFormat("no QNX6 superblock")
            try:
                fs = _Qnx6(f, offset, end, rel)
            except _Bad as ex:
                raise NotThisFormat(str(ex))
            ctx.meta.update({"block_size": fs.bs, "endianness": "big" if fs.e == ">" else "little",
                             "superblock_offset": rel, "num_blocks": fs.num_blocks})
            if rel:
                # the boot area before the superblock holds QNX's partition boot loader ("QNX v1.2b Boot Loader")
                bm = QNX_BOOT_LOADER.search(read_at(f, offset, min(rel, QNX6_SB_OFF)))
                if bm:
                    ctx.meta["boot_loader"] = bm.group(0).decode("ascii")
                    ctx.meta["boot_loader_version"] = bm.group(1).decode("ascii")
            _qnx6_emit(ctx, fs)


HANDLERS = [QnxIfs, Qnx6]
