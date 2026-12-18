"""Filesystem images: squashfs, ext2/3/4, cramfs and romfs.

squashfs: little-endian v4 images are read with PySquashfsImage (pure Python). SquashFS 2.x and 3.x (both byte
orders, including the vendor magics shsq/qshs/sqlz/tqsh/hsqt) and big-endian v4 are read by the pure-Python reader in squashfs_legacy.py (zlib, LZMA, and for v4 gzip,
xz, lz4 and zstd when their modules import). Only when that reader fails before adding anything, or the
little-endian library cannot read an image, does an external ``unsquashfs`` or ``sasquatch`` on PATH get
used; otherwise the handler declines. SquashFS 1.x is not recognised.

ext2/3/4: inodes that use extents or inline data are read through the ``ext4`` library. Inodes that use
the classic indirect block map are read here: the library maps only extents and would silently return
zero-filled content for them. Symlinks are read from the inode and never followed; directory loops are
cut by inode number.

cramfs and romfs: pure Python readers. cramfs supports both byte orders; romfs is big-endian only.
"""

from __future__ import annotations

import io
import itertools
import os
import shutil
import stat
import struct
import subprocess
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Iterator, NamedTuple

from ..base import ExtractContext, Handler, LimitExceeded, Match, NotThisFormat, Window, read_at
from . import fs3_ext, fs10_extinline, squashfs_legacy, squashfs_v1

MAX_DIR_DEPTH = 256
MAX_DIR_BYTES = 64 << 20  # a directory's entries are read into memory: no real directory is larger
PATH_MAX = 4096  # a symlink target is at most this long on Linux
PAGE = 4096
CHUNK = 1 << 20
EXTERNAL_TIMEOUT_S = 600


class _Bad(Exception):
    """Internal: a structure inside the image is inconsistent. Never escapes extract()."""


class Unreadable(Exception):
    """A validated image no available reader can open (not a false carve: the engine reports it)."""


class _Fallback(Exception):
    """Internal: the squashfs library cannot read this image; try the external tool."""


def _join(prefix: str, name: str) -> str:
    return f"{prefix}/{name}" if prefix else name


def _decode(b: bytes) -> str:
    return b.decode("utf-8", "surrogateescape")


class _GenReader(io.RawIOBase):
    """Adapts a bytes iterator to a readable stream for ``ctx.add_file``."""

    def __init__(self, chunks: Iterator[bytes]):
        self.chunks = chunks
        self.buf = b""
        self.done = False

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[override]
        while not self.buf and not self.done:
            try:
                self.buf = next(self.chunks)
            except StopIteration:
                self.done = True
        n = min(len(b), len(self.buf))
        b[:n] = self.buf[:n]
        self.buf = self.buf[n:]
        return n


class _Region:
    """Bounds-checked reads relative to the start of one filesystem image."""

    def __init__(self, f: BinaryIO, offset: int, size: int):
        self.f = f
        self.base = offset
        self.size = size

    def read(self, rel: int, n: int) -> bytes:
        if rel < 0 or n < 0 or rel + n > self.size:
            raise _Bad(f"read of {n} bytes at {rel:#x} is outside the image ({self.size:#x} bytes)")
        self.f.seek(self.base + rel)
        data = self.f.read(n)
        if len(data) != n:
            raise _Bad(f"short read at {rel:#x}")
        return data

    def avail(self, rel: int, n: int) -> bytes:
        if rel < 0 or rel >= self.size:
            return b""
        n = max(0, min(n, self.size - rel))
        self.f.seek(self.base + rel)
        return self.f.read(n)


def _run_guarded(ctx: ExtractContext, fmt: str, fn, *args) -> None:
    """Run a pure-Python walker; malformed data becomes NotThisFormat (no entries) or a warning."""
    try:
        fn(*args)
    except (_Bad, OSError, ValueError, IndexError, struct.error, zlib.error) as ex:
        if not ctx.entries:
            raise NotThisFormat(f"{fmt}: {ex}") from ex
        ctx.warn(f"{fmt} tree truncated: {ex}")


# --------------------------------------------------------------------------- squashfs

SQ_COMPRESSION = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}


class Squashfs(Handler):
    name = "squashfs"
    fmt = "squashfs"
    magics = [(0, m) for m in squashfs_legacy.MAGIC_ORDER]  # standard and vendor magics
    is_filesystem = True
    isolate = True
    priority = 60

    def probe(self, f, offset, size):
        sb = read_at(f, offset, 128)  # v2/v3 superblocks are 119 bytes; v4 uses the first 96
        if len(sb) < 96:
            return None
        if sb[:4] not in (b"hsqs", b"sqsh"):
            # vendor magic: 2.x/3.x only, byte order and first metadata block checked by the legacy reader
            if sb[:4] not in squashfs_legacy.MAGIC_ORDER:
                return None
            info = squashfs_legacy.probe_legacy(sb, size - offset, f, offset)
            if info is None:
                return None
            length = info.pop("length")
            return self.match(offset, length, **info)
        if sb[:4] == b"hsqs":
            e = "<"
        elif sb[:4] == b"sqsh":
            e = ">"
        else:
            return None
        (_magic, inodes, _mkfs, block_size, _frags, compression, block_log, _flags, _no_ids, major, minor,
         _root, bytes_used, id_table, _xattr, inode_table, dir_table, _frag_table, _lookup) = struct.unpack_from(
            e + "IIIIIHHHHHHQQQQQQQQ", sb, 0)
        if major in (2, 3):
            info = squashfs_legacy.probe_legacy(sb, size - offset)
            if info is None:
                return None
            length = info.pop("length")
            return self.match(offset, length, **info)
        if major != 4 or minor != 0:
            return None
        if not 1 <= compression <= 6 or inodes == 0:
            return None
        if (block_size < PAGE or block_size > (1 << 20) or block_size & (block_size - 1)
                or block_log != block_size.bit_length() - 1):
            return None
        remaining = size - offset
        if remaining < 96 or bytes_used == 0:
            return None
        if max(id_table, inode_table, dir_table) >= bytes_used:
            return None
        truncated = bytes_used > remaining
        if truncated:
            # Truncated dumps are common (images cut at the last written sector). Accept when the
            # metadata needed to list files is present and only a small tail is missing.
            if max(inode_table, dir_table) >= remaining or bytes_used - remaining > max(1 << 20, bytes_used // 10):
                return None
        length = min(remaining, (bytes_used + PAGE - 1) & ~(PAGE - 1))
        return self.match(offset, length, endian=e, major=4, version="4.0", block_size=block_size, compression=compression,
                          compression_name=SQ_COMPRESSION.get(compression, "?"), inodes=inodes,
                          bytes_used=bytes_used, truncated=truncated)

    def extract(self, src, offset, length, ctx, m):
        info = m.info
        ctx.consumed = info.get("bytes_used")
        ctx.meta["squashfs"] = {k: info[k] for k in ("version", "block_size", "compression", "inodes",
                                                     "bytes_used") if k in info}
        try:
            if info.get("truncated") and info.get("major") == 4:
                missing = info["bytes_used"] - length
                ctx.warn(f"squashfs truncated: last {missing} bytes missing; padded with zeros")
                ctx.meta["truncated_bytes"] = missing
                padded = ctx.tempdir() / "padded.sqsh"
                _copy_region(Path(src), offset, length, padded, ctx.limits.max_file_bytes)
                _repair_truncated_squashfs(padded, length, info, ctx)
                src, offset, length = padded, 0, None
            elif info.get("truncated"):
                ctx.warn(f"squashfs truncated: last {info['bytes_used'] - length} bytes missing; "
                         "reading what is present")
                ctx.meta["truncated_bytes"] = info["bytes_used"] - length
            if info.get("major") == 4 and info.get("endian") == "<":
                # little-endian v4 stays on the library; when it cannot open the image (it has no lz4 or lzma
                # block decoder) the pure reader, which does, runs before the external tool
                try:
                    _squashfs_library(Path(src), offset, ctx)
                    return
                except _Fallback as ex:
                    why = f"library could not read it ({ex})"
                try:
                    squashfs_legacy.read_image(Path(src), offset, length, ctx)
                    return
                except LimitExceeded:
                    raise
                except Exception as ex:  # noqa: BLE001 - any reader failure means "try the external tool"
                    if ctx.entries:
                        ctx.warn(f"squashfs reader stopped early: {type(ex).__name__}: {ex}")
                        return
                    why = f"{why}; pure reader could not read it ({type(ex).__name__}: {ex})"
                _squashfs_external(Path(src), offset, length, ctx, why)
                return
            # SquashFS 2.x, 3.x (either byte order) and big-endian 4.0: the pure reader. The external tool only
            # runs when the reader fails before it has added any entry (a partial tree is kept otherwise).
            try:
                squashfs_legacy.read_image(Path(src), offset, length, ctx)
            except LimitExceeded:
                raise
            except Exception as ex:  # noqa: BLE001 - any reader failure means "try the external tool"
                if ctx.entries:
                    ctx.warn(f"squashfs reader stopped early: {type(ex).__name__}: {ex}")
                    return
                _squashfs_external(Path(src), offset, length, ctx,
                                   f"pure reader could not read it ({type(ex).__name__}: {ex})")
        except (LimitExceeded, NotThisFormat, Unreadable):
            raise
        except Exception as ex:  # noqa: BLE001 - never let a library crash escape as anything else
            raise NotThisFormat(f"squashfs: {type(ex).__name__}: {ex}") from ex


class SquashfsLegacy(Handler):
    """squashfs 1-3 and vendor-magic variants (``shsq``, ``qshs``, ``tqsh``, ``hsqt``, ``sqlz``), validated by their
    version field. Versions 1-3 are read here (firmbom.extract.handlers.squashfs_legacy); what that cannot read goes to
    ``unsquashfs``/``sasquatch`` when one is on PATH, and otherwise is reported as an image that could not be read (a
    router's old rootfs, with every package in it), never dropped as plain data. The superblock puts the major version
    at byte 28 in every release."""

    name = "squashfs-legacy"
    fmt = "squashfs"
    magics = [(0, b"hsqs"), (0, b"sqsh"), (0, b"shsq"), (0, b"qshs"), (0, b"tqsh"), (0, b"hsqt"), (0, b"sqlz")]
    is_filesystem = True
    isolate = True
    priority = 55  # below the v4 reader, which takes every image it can read

    def probe(self, f, offset, size):
        sb = read_at(f, offset, 119)
        if len(sb) < 64:
            return None
        magic = sb[:4]
        little = magic in (b"hsqs", b"shsq", b"hsqt", b"sqlz")
        e = "<" if little else ">"
        inodes, bytes_used = struct.unpack_from(e + "II", sb, 4)
        major, minor = struct.unpack_from(e + "HH", sb, 28)
        if magic in (b"hsqs", b"sqsh"):
            if not 1 <= major <= 3:  # version 4 is the main handler's
                return None
        elif not 1 <= major <= 4:
            return None
        if major == 3 and len(sb) >= 71:
            (bytes_used,) = struct.unpack_from(e + "Q", sb, 63)  # 3.x: the 64-bit field is the one that counts
        if minor > 9 or not 0 < inodes < (1 << 24) or not 0x30 < bytes_used <= size - offset + (1 << 20):
            return None
        return self.match(offset, min(bytes_used, size - offset), endian=e, version=major,
                          bytes_used=bytes_used, vendor_magic=magic.decode("latin-1"))

    def extract(self, src, offset, length, ctx, m):
        info = m.info
        ctx.consumed = info.get("bytes_used")
        ctx.meta["squashfs"] = {"version": info["version"], "bytes_used": info["bytes_used"],
                                "vendor_magic": info["vendor_magic"]}
        why = f"squashfs v{info['version']} ({info['vendor_magic']}, {'little' if info['endian'] == '<' else 'big'}-endian)"
        if info["version"] == 1:
            # the 1.0 layout has its own pure reader; it adds nothing when the superblock or root is unreadable
            try:
                squashfs_v1.read_v1_image(Path(src), offset, length, ctx)
                return
            except LimitExceeded:
                raise
            except Exception as ex:  # noqa: BLE001 - any reader failure means "try the external tool"
                if ctx.entries:
                    ctx.warn(f"squashfs 1.0 reader stopped early: {type(ex).__name__}: {ex}")
                    return
                why = f"{why}; pure 1.0 reader could not read it ({type(ex).__name__}: {ex})"
        # the pure-Python reader (handler "squashfs", priority 60) has already failed on this image: only the external
        # tools are left
        try:
            _squashfs_external(Path(src), offset, length, ctx, why)
        except NotThisFormat as ex:
            # a real, validated image that could not be read: not a false carve
            raise RuntimeError(f"{ex}") from ex

def _repair_truncated_squashfs(path: Path, avail: int, info: dict, ctx: ExtractContext) -> None:
    """Make a truncated (little-endian) squashfs mountable by the library.

    Tables that lie in the missing tail are replaced: the uid/gid table gets a synthetic all-zero
    table appended (ownership is irrelevant for an SBOM), the export and xattr tables are disabled.
    The fragment table is kept if present; files whose fragments are lost fail individually.
    """
    with open(path, "r+b") as f:
        sb = bytearray(f.read(96))
        e = "<" if sb[:4] == b"hsqs" else ">"
        no_ids = struct.unpack_from(e + "H", sb, 26)[0]
        id_table = struct.unpack_from(e + "Q", sb, 48)[0]
        f.seek(0, os.SEEK_END)
        end = f.tell()
        # pad to a sector boundary so trailing partial reads stay in-file
        f.write(b"\x00" * ((-end) % 8))
        end = f.tell()
        n_ids = max(1, no_ids)
        n_blocks = (n_ids * 4 + 8191) // 8192
        if id_table + 8 * n_blocks > avail:
            blocks_at = []
            left = n_ids * 4
            for _ in range(n_blocks):
                chunk = min(8192, left)
                blocks_at.append(f.tell())
                f.write(struct.pack(e + "H", 0x8000 | chunk) + b"\x00" * chunk)  # uncompressed metadata block
                left -= chunk
            index_at = f.tell()
            for b in blocks_at:
                f.write(struct.pack(e + "Q", b))
            struct.pack_into(e + "Q", sb, 48, index_at)
            ctx.warn("squashfs id table lost to truncation; replaced with zeros")
        for off_field in (56, 88):  # xattr_id_table_start, lookup_table_start
            v = struct.unpack_from(e + "Q", sb, off_field)[0]
            if v != 0xFFFFFFFFFFFFFFFF and v + 8 > avail:
                struct.pack_into(e + "Q", sb, off_field, 0xFFFFFFFFFFFFFFFF)
        new_end = f.tell()
        struct.pack_into(e + "Q", sb, 40, new_end)
        f.write(b"\x00" * PAGE)
        f.seek(0)
        f.write(sb)


def _register_lzma_compressor() -> None:
    """PySquashfsImage reads gzip, lzo, xz, lz4 and zstd but not LZMA1 (compression id 2), the compressor of D-Link,
    TP-Link, OpenWrt-era and many other vendor images (a block is a complete .lzma stream, header included). Python's
    lzma module reads it, so register it with the library."""
    try:
        from PySquashfsImage import compressor as comp
    except ImportError:
        return
    if 2 in comp.compressors:
        return
    import lzma

    class LzmaCompressor(comp.Compressor):
        name = "lzma"

        def uncompress(self, src, size, outsize):
            data = bytes(src)
            # a complete .lzma stream (13-byte header with the size) ...
            try:
                d = lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=256 << 20)  # the header names the dictionary
                out = d.decompress(data)
                if d.eof or len(out) >= (outsize or 0):
                    return out
            except lzma.LZMAError:
                pass
            # ... or, as sasquatch/OpenWrt-era mksquashfs write it, props and dictionary size (5 bytes) and then a
            # raw stream whose length is the block's known size
            props = data[0]
            if props >= 225 or len(data) < 6:
                raise ValueError("not an lzma block")
            dict_size = max(int.from_bytes(data[1:5], "little"), 4096)
            filt = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": props % 9, "lp": (props // 9) % 5,
                     "pb": props // 45}]
            d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filt)
            return d.decompress(data[5:], max_length=outsize) if outsize else d.decompress(data[5:])

    comp.compressors[2] = LzmaCompressor


class _SquashLZO:
    """squashfs compression 3 through lzallright (PySquashfsImage expects the python-lzo module)."""
    name = "lzo"

    def uncompress(self, src, size, outsize):
        from lzallright import LZOCompressor
        return LZOCompressor.decompress(bytes(src), output_size_hint=outsize)[:outsize]


def _register_squashfs_compressors() -> None:
    """LZO for PySquashfsImage when python-lzo is missing (LZMA: _register_lzma_compressor)."""
    try:
        from PySquashfsImage import compressor
        from PySquashfsImage.const import Compression
    except ImportError:
        return
    import importlib.util
    # the library's own LZO class needs python-lzo; lzallright (a firmbom dependency) stands in for it
    if importlib.util.find_spec("lzo") is None and importlib.util.find_spec("lzallright") is not None:
        compressor.compressors[Compression.LZO] = _SquashLZO


def _squashfs_library(src: Path, offset: int, ctx: ExtractContext) -> None:
    try:
        from PySquashfsImage import SquashFsImage
    except ImportError as ex:
        raise _Fallback(f"PySquashfsImage not importable: {ex}") from ex
    _register_lzma_compressor()
    _register_squashfs_compressors()
    with open(src, "rb") as fh:
        try:
            img = SquashFsImage(fh, offset=offset, closefd=False)
            root = img.root
        except Exception as ex:  # noqa: BLE001 - any failure to open means "use the external tool"
            raise _Fallback(f"{type(ex).__name__}: {ex}") from ex
        seen: set[int] = set()
        stack: list[tuple[Any, str, int]] = [(root, "", 0)]
        while stack:
            d, prefix, depth = stack.pop()
            try:
                children = list(d.children.values())
            except Exception as ex:  # noqa: BLE001
                ctx.warn(f"squashfs directory {prefix or '/'} unreadable: {type(ex).__name__}: {ex}")
                continue
            for child in children:
                ctx.check()
                try:
                    rel = _join(prefix, child.name)
                    mode = int(child.mode) & 0xFFFF
                    # the build stamp (SOURCE_DATE_EPOCH or mkfs -fixed-time): release evidence for known files
                    t = getattr(child, "time", None)
                    mt = {"mtime": int(t)} if isinstance(t, int) and t > 0 else {}
                    if child.is_dir:
                        # by inode number: an empty directory's listing position is the next directory's
                        key = int(child.inode.inode_number)
                        if key in seen:
                            ctx.warn(f"squashfs directory loop at {rel}")
                            continue
                        seen.add(key)
                        ctx.add_dir(rel, mode=mode)
                        if depth + 1 < MAX_DIR_DEPTH:
                            stack.append((child, rel, depth + 1))
                        else:
                            ctx.warn(f"squashfs directory depth limit at {rel}")
                    elif child.is_symlink:
                        ctx.add_symlink(rel, child.readlink(), mode=mode, meta=mt)
                    elif child.is_file:
                        ctx.add_file(rel, _GenReader(img.iter_file(child.inode)), mode=mode, meta=mt)
                    elif child.is_block_device or child.is_char_device:
                        ctx.add_other(rel, "device", mode=mode)
                    elif child.is_fifo:
                        ctx.add_other(rel, "fifo", mode=mode)
                    elif child.is_socket:
                        ctx.add_other(rel, "socket", mode=mode)
                    else:
                        ctx.add_other(rel, "unknown", mode=mode)
                except LimitExceeded:
                    raise
                except Exception as ex:  # noqa: BLE001 - one bad entry must not stop the image
                    ctx.warn(f"squashfs entry {prefix or '/'}: {type(ex).__name__}: {ex}")


def _copy_region(src: Path, offset: int, length: int | None, dst: Path, limit: int) -> None:
    with open(src, "rb") as f:
        f.seek(0, os.SEEK_END)
        avail = max(0, f.tell() - offset)
        n = avail if length is None else min(length, avail)
        if n > limit:
            raise LimitExceeded(f"squashfs image of {n} bytes is too large for the external tool")
        f.seek(offset)
        left = n
        with open(dst, "wb") as out:
            while left > 0:
                chunk = f.read(min(CHUNK, left))
                if not chunk:
                    break
                out.write(chunk)
                left -= len(chunk)


def _squashfs_external(src: Path, offset: int, length: int | None, ctx: ExtractContext, why: str) -> None:
    tool = shutil.which("unsquashfs") or shutil.which("sasquatch")
    if tool is None:
        # a superblock that validated is a real image: say so (a carved one is reported as failed, not dropped)
        raise Unreadable(f"{why}; no unsquashfs or sasquatch on PATH")
    tool_name = Path(tool).name
    work = ctx.tempdir()
    image = work / "image.sqsh"
    _copy_region(src, offset, length, image, ctx.limits.max_file_bytes)
    out = work / "tree"
    try:
        proc = subprocess.run([tool, "-no-progress", "-no-xattrs", "-f", "-d", str(out), str(image)],
                              capture_output=True, timeout=EXTERNAL_TIMEOUT_S, cwd=str(work))
    except (OSError, subprocess.SubprocessError) as ex:
        raise NotThisFormat(f"{why}; {tool_name} failed: {ex}") from ex
    if not out.is_dir():
        tail = (proc.stderr or b"")[-300:].decode("utf-8", "replace").strip()
        raise NotThisFormat(f"{why}; {tool_name} extracted nothing: {tail}")
    if proc.returncode:
        ctx.warn(f"{tool_name} exited {proc.returncode}; partial tree kept")
    ctx.ingest_tree(out)


# --------------------------------------------------------------------------- ext2/3/4

EXT_COMPAT_HAS_JOURNAL = 0x0004
EXT_INCOMPAT_64BIT = 0x0080
EXT_INCOMPAT_EXTENTS_OR_FLEX = 0x0040 | 0x0200
EXT4_ENCRYPT_FL = 0x00000800
EXT4_EXTENTS_FL = 0x00080000
EXT4_INLINE_DATA_FL = 0x10000000


class Ext(Handler):
    name = "ext"
    fmt = "ext2"  # the match carries the real ext2/ext3/ext4 label
    magics = [(0x438, b"\x53\xef")]
    is_filesystem = True
    isolate = True
    priority = 50

    def probe(self, f, offset, size):
        sb = read_at(f, offset + 1024, 1024)
        if len(sb) < 1024 or sb[0x38:0x3A] != b"\x53\xef":
            return None
        info = self._sb_info(sb, size - offset)
        if info is not None:
            gd_block = 2 if info["block_size"] == 1024 and info["first_data"] == 0 else info["first_data"] + 1
            gd = read_at(f, offset + gd_block * info["block_size"], 32)
            if len(gd) >= 16 and 0 < struct.unpack_from("<I", gd, 8)[0] < info["blocks"]:
                return self._match(offset, size - offset, info)
        return self._salvage_probe(f, offset, size, sb)

    def _salvage_probe(self, f, offset, size, primary):
        """The primary superblock or first group descriptor is unusable: look for a backup superblock."""
        for group, boff, bs in fs3_ext.backup_candidates(primary, size - offset):
            bsb = read_at(f, offset + boff, 1024)
            if len(bsb) < 1024 or bsb[0x38:0x3A] != b"\x53\xef" or struct.unpack_from("<H", bsb, 0x5A)[0] != group:
                continue
            info = self._sb_info(bsb, size - offset)
            if info is None or info["block_size"] != bs:
                continue
            gd = read_at(f, offset + boff - boff % bs + bs, 32)
            if len(gd) < 16 or not 0 < struct.unpack_from("<I", gd, 8)[0] < info["blocks"]:
                continue
            info["backup_group"] = group
            info["backup_offset"] = boff
            return self._match(offset, size - offset, info)
        return None

    def _match(self, offset, remaining, info):
        length = min(info["blocks"] * info["block_size"], remaining)
        return Match(self.name, offset, length, info["fmt"], {k: v for k, v in info.items() if k != "fmt"} | {
            "revision": info["revision"]})

    def _sb_info(self, sb, remaining):
        """Superblock-only consistency checks; the facts of a plausible volume, else None."""

        def u32(o: int) -> int:
            return struct.unpack_from("<I", sb, o)[0]

        inodes_count = u32(0x00)
        blocks_lo = u32(0x04)
        first_data = u32(0x14)
        log_bs = u32(0x18)
        blocks_per_group = u32(0x20)
        inodes_per_group = u32(0x28)
        rev = u32(0x4C)
        inode_size = struct.unpack_from("<H", sb, 0x58)[0] if rev else 128
        first_ino = u32(0x54)
        feat_compat = u32(0x5C)
        feat_incompat = u32(0x60)
        feat_ro = u32(0x64)
        is64 = bool(feat_incompat & EXT_INCOMPAT_64BIT)
        blocks_hi = u32(0x150) if is64 else 0
        desc_size = struct.unpack_from("<H", sb, 0xFE)[0] if is64 else 32
        if log_bs > 6 or rev not in (0, 1):
            return None
        bs = 1024 << log_bs
        if inodes_count == 0 or blocks_per_group == 0 or inodes_per_group == 0:
            return None
        group_cap = 8 * bs
        if feat_ro & 0x200:  # bigalloc: the bitmap holds clusters, so a group spans cluster-ratio times as many blocks
            log_cluster = u32(0x1C)
            if not log_bs <= log_cluster <= 29 or not feat_incompat & 0x40:
                return None
            group_cap *= 1 << (log_cluster - log_bs)
        if blocks_per_group > group_cap or inodes_per_group > 8 * bs:
            return None
        if first_data != (1 if bs == 1024 and not feat_ro & 0x200 else 0):  # bigalloc volumes start at block 0
            return None
        if is64 and desc_size not in (32, 64):
            return None
        if rev >= 1 and (inode_size < 128 or inode_size > bs or inode_size & (inode_size - 1) or first_ino < 11):
            return None
        blocks = blocks_lo | (blocks_hi << 32)
        if blocks == 0:
            return None
        groups = (blocks - first_data + blocks_per_group - 1) // blocks_per_group
        if groups == 0 or groups > (1 << 16):
            return None
        if inodes_count != inodes_per_group * groups:
            return None
        if remaining < 2048:
            return None
        if feat_incompat & EXT_INCOMPAT_EXTENTS_OR_FLEX or is64:
            fmt = "ext4"
        elif feat_compat & EXT_COMPAT_HAS_JOURNAL:
            fmt = "ext3"
        else:
            fmt = "ext2"
        return {"fmt": fmt, "block_size": bs, "blocks": blocks, "inodes": inodes_count, "revision": rev,
                "journal": bool(feat_compat & EXT_COMPAT_HAS_JOURNAL), "first_data": first_data, "groups": groups,
                "desc_size": desc_size, "needs_recovery": bool(feat_incompat & 0x4)}
    def _journal(self, vol, stream, bs, info, ctx) -> dict:
        """Committed, not yet checkpointed journal transactions as replacement blocks ({} when none or unreadable)."""
        if not info.get("journal"):
            return {}
        try:
            walker = _ExtWalker(vol, bs, info["blocks"], ctx)
            jraw = walker.raw_inode(8)
            if walker.library_inode(jraw):
                jf = vol.inodes[8].open("rb")

                def read_jblock(n: int) -> bytes:
                    jf.seek(n * bs)
                    return jf.read(bs).ljust(bs, b"\0")
            else:  # an ext3 journal is block-mapped: the library does not follow indirect blocks
                nj = (walker.size(jraw) + bs - 1) // bs
                if nj > min(info["blocks"], 1 << 20):  # a journal is at most a fraction of the volume (1 GiB at 1 KiB)
                    raise _Bad(f"journal inode claims {nj} blocks")
                jmap = []
                for i, jb in enumerate(itertools.islice(walker.block_numbers(jraw), nj)):
                    if i & 4095 == 0:
                        ctx.check()
                    jmap.append(jb)

                def read_jblock(n: int) -> bytes:
                    return walker.read_block(jmap[n]) if n < len(jmap) and jmap[n] else bytes(bs)

            blocks = fs3_ext.replay_journal(read_jblock, bs, ctx)
        except LimitExceeded:
            raise
        except Exception as ex:  # noqa: BLE001 - an unreadable journal leaves the volume as it is on disk
            ctx.warn(f"ext: journal not replayed: {type(ex).__name__}: {ex}")
            return {}
        if blocks:
            ctx.warn(f"ext: replayed {len(blocks)} blocks of committed journal transactions (not yet on disk)")
            ctx.meta["ext"]["journal_replayed_blocks"] = len(blocks)
        return blocks
    def extract(self, src, offset, length, ctx, m):
        bs = m.info.get("block_size", 1024)
        blocks = m.info.get("blocks", 0)
        ctx.consumed = blocks * bs or None
        ctx.meta["ext"] = {k: m.info[k] for k in ("block_size", "blocks", "inodes", "revision", "journal")
                           if k in m.info}
        if bs == 1024 and m.info.get("first_data") == 0:
            # bigalloc with 1 KiB blocks: the group descriptors sit in block 2 while the library looks in block 1
            ctx.add_other("ext-volume", "bigalloc-1k")
            ctx.warn("ext: bigalloc volume with 1 KiB blocks (descriptors in block 2) is not read")
            ctx.meta["ext"]["closed"] = "bigalloc with 1 KiB blocks"
            return
        try:
            from ext4 import Volume
        except Exception as ex:  # noqa: BLE001
            raise NotThisFormat(f"ext4 library unavailable: {type(ex).__name__}: {ex}") from ex
        try:
            with open(src, "rb") as f:
                window = io.BufferedReader(Window(f, offset, length), 1 << 16)
                stream: Any = window
                if "backup_group" in m.info:
                    patches = fs3_ext.salvage_patches(window, 0, 0, bs, m.info["backup_group"], m.info["backup_offset"],
                                                      m.info["groups"], m.info["desc_size"])
                    stream = io.BufferedReader(fs3_ext.Overlay(window, bs, patches), 1 << 16)
                    ctx.warn(f"ext: primary superblock or group descriptors unusable; read the backup in block group "
                             f"{m.info['backup_group']}")
                    ctx.meta["ext"]["backup_group"] = m.info["backup_group"]
                try:
                    vol = Volume(stream, ignore_checksum=True)
                except Exception as ex:  # noqa: BLE001
                    raise NotThisFormat(f"ext superblock rejected: {type(ex).__name__}: {ex}") from ex
                replay = self._journal(vol, stream, bs, m.info, ctx)
                if replay:
                    stream = io.BufferedReader(fs3_ext.Overlay(stream, bs, [], replay), 1 << 16)
                    vol = Volume(stream, ignore_checksum=True)
                _ExtWalker(vol, bs, blocks, ctx).walk()
        except (LimitExceeded, NotThisFormat):
            raise
        except Exception as ex:  # noqa: BLE001
            raise NotThisFormat(f"ext: {type(ex).__name__}: {ex}") from ex


class _ExtWalker:
    """Walks one ext2/3/4 volume; see the module docstring for the split between library and own code."""

    def __init__(self, vol: Any, bs: int, blocks: int, ctx: ExtractContext):
        self.vol = vol
        self.bs = bs
        self.blocks = blocks
        self.ctx = ctx
        self.ppb = bs // 4

    # -- raw inode access -------------------------------------------------------
    def raw_inode(self, ino: int) -> bytes:
        self.vol.seek(self.vol.inodes.offset(ino))
        raw = self.vol.read(128)
        if len(raw) < 128:
            raise _Bad(f"inode {ino} is outside the image")
        return raw

    def full_inode(self, ino: int) -> bytes:
        """The whole on-disk inode (``s_inode_size`` bytes), with its in-inode extended attributes."""
        self.vol.seek(1024 + 0x58)
        isize = struct.unpack("<H", self.vol.read(2))[0]
        if isize < 128 or isize > self.bs:
            isize = 128
        self.vol.seek(self.vol.inodes.offset(ino))
        raw = self.vol.read(isize)
        if len(raw) < isize:
            raise _Bad(f"inode {ino} is outside the image")
        return raw

    @staticmethod
    def _u32(raw: bytes, off: int) -> int:
        return struct.unpack_from("<I", raw, off)[0]

    @staticmethod
    def _mode(raw: bytes) -> int:
        return struct.unpack_from("<H", raw, 0)[0]

    def size(self, raw: bytes) -> int:
        lo = self._u32(raw, 4)
        if stat.S_ISREG(self._mode(raw)):
            return lo | (self._u32(raw, 108) << 32)
        return lo

    def library_inode(self, raw: bytes) -> bool:
        return bool(self._u32(raw, 32) & (EXT4_EXTENTS_FL | EXT4_INLINE_DATA_FL))

    # -- indirect block map (classic ext2/ext3 inodes) --------------------------
    def read_block(self, b: int) -> bytes:
        if b >= self.blocks:
            raise _Bad(f"block {b} is beyond the filesystem")
        self.vol.seek(b * self.bs)
        data = self.vol.read(self.bs)
        if len(data) != self.bs:
            raise _Bad(f"block {b} is truncated")
        return data

    def _indirect(self, block: int, level: int) -> Iterator[int]:
        if block == 0:  # a hole covers its whole subtree
            for _ in range(self.ppb ** level):
                yield 0
            return
        ptrs = struct.unpack(f"<{self.ppb}I", self.read_block(block))
        for p in ptrs:
            if level == 1:
                yield p
            else:
                yield from self._indirect(p, level - 1)

    def block_numbers(self, raw: bytes) -> Iterator[int]:
        i_block = struct.unpack_from("<15I", raw, 40)
        yield from i_block[:12]
        yield from self._indirect(i_block[12], 1)
        yield from self._indirect(i_block[13], 2)
        yield from self._indirect(i_block[14], 3)

    def indirect_chunks(self, raw: bytes, size: int) -> Iterator[bytes]:
        nblocks = (size + self.bs - 1) // self.bs
        zero = bytes(self.bs)
        left = size
        for i, b in enumerate(self.block_numbers(raw)):
            if i >= nblocks:
                return
            self.ctx.check()
            data = zero if b == 0 else self.read_block(b)
            take = data[: min(self.bs, left)]
            left -= len(take)
            yield take

    # -- directories and tree walk ----------------------------------------------
    def dir_entries(self, ino: int) -> list[tuple[bytes, int]]:
        raw = self.raw_inode(ino)
        if self._u32(raw, 32) & fs10_extinline.INLINE_DATA_FL and stat.S_ISDIR(self._mode(raw)):
            # the library mistakes the inline directory's i_block for entries
            return fs10_extinline.dir_entries(self.full_inode(ino))
        if self.library_inode(raw):
            return [(d.name_bytes, int(d.inode)) for d, _ft in self.vol.inodes[ino].opendir()]
        size = self.size(raw)
        if size > MAX_DIR_BYTES:
            # the directory's declared size is read whole into memory: a hostile size (4 GiB of zero-hole blocks was
            # fuzzed in) must not get there
            raise _Bad(f"directory inode {ino} claims {size} bytes")
        data = b"".join(self.indirect_chunks(raw, size))
        out: list[tuple[bytes, int]] = []
        pos = 0
        while pos + 8 <= len(data):
            child, rec_len, name_len = struct.unpack_from("<IHB", data, pos)
            if rec_len < 8 or name_len > rec_len - 8:
                break
            if child and name_len:
                out.append((data[pos + 8: pos + 8 + name_len], child))
            pos += rec_len
        return out

    def add(self, ino: int, rel: str, depth: int, stack: list, seen: set[int]) -> None:
        ctx = self.ctx
        raw = self.raw_inode(ino)
        mode = self._mode(raw)
        lib = self.library_inode(raw)
        inline = bool(self._u32(raw, 32) & fs10_extinline.INLINE_DATA_FL)
        t = self._u32(raw, 16) if len(raw) >= 20 else 0  # i_mtime: the build stamp, release evidence
        mt = {"mtime": t} if t > 0 else {}
        if self._u32(raw, 32) & EXT4_ENCRYPT_FL:
            # fscrypt: file names, file contents and symlink targets are ciphertext without the master key. Named, not
            # read (reading them would yield binary names and noise that looks like data)
            if stat.S_ISDIR(mode):
                ctx.add_dir(rel, mode=mode)
                n = sum(1 for nm, _c in self.dir_entries(ino) if nm not in (b".", b".."))
                ctx.add_other(f"{rel}/encrypted-directory-contents", "encrypted")
                ctx.warn(f"{rel}: fscrypt-encrypted directory ({n} entries); names and contents need the key, "
                         "not read")
                seen.add(ino)
            else:
                ctx.add_other(rel, "encrypted", mode=mode)
                ctx.warn(f"{rel}: fscrypt-encrypted; not read")
            ctx.meta.setdefault("ext", {})["encrypted_entries"] = ctx.meta.get("ext", {}).get("encrypted_entries", 0) + 1
            return
        if stat.S_ISDIR(mode):
            if ino in seen:
                ctx.warn(f"ext directory loop at {rel}")
                return
            seen.add(ino)
            ctx.add_dir(rel, mode=mode)
            if depth + 1 < MAX_DIR_DEPTH:
                stack.append((ino, rel, depth + 1))
            else:
                ctx.warn(f"ext directory depth limit at {rel}")
        elif stat.S_ISLNK(mode):
            size = self.size(raw)
            if inline:
                target = fs10_extinline.file_data(self.full_inode(ino))[0]
            elif lib:
                target = self.vol.inodes[ino].readlink()
            elif size <= 60 and self._u32(raw, 28) == (self.bs // 512 if self._u32(raw, 104) else 0):
                # fast symlink: target stored in i_block. i_blocks is 0, or one block when an extended-attribute block
                # (i_file_acl) is attached: the kernel's ext4_inode_is_fast_symlink subtracts it
                target = raw[40: 40 + size]
            else:
                if size > PATH_MAX:
                    raise _Bad(f"symlink inode {ino} target of {size} bytes is longer than PATH_MAX")
                target = b"".join(self.indirect_chunks(raw, size))
            ctx.add_symlink(rel, target, mode=mode, meta=mt)
        elif stat.S_ISREG(mode):
            size = self.size(raw)
            if size > max(1 << 30, 256 * self.blocks * self.bs):
                # a sparse file this much larger than its volume is a damaged size field; zero-filling it would take hours
                ctx.add_other(rel, "damaged", mode=mode)
                ctx.warn(f"{rel}: size {size} is implausible for a {self.blocks * self.bs}-byte volume; not extracted")
                return
            if inline:
                data, padded = fs10_extinline.file_data(self.full_inode(ino))
                if padded:
                    ctx.warn(f"{rel}: inline-data file of {size} bytes stores less than its size; "
                             "the rest reads as zeros")
                stream: Any = io.BytesIO(data)
            elif lib:
                stream = self.vol.inodes[ino].open("rb")
            else:
                stream = _GenReader(self.indirect_chunks(raw, size))
            ctx.add_file(rel, stream, mode=mode, length=size, meta=mt)
        elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
            ctx.add_other(rel, "device", mode=mode)
        elif stat.S_ISFIFO(mode):
            ctx.add_other(rel, "fifo", mode=mode)
        elif stat.S_ISSOCK(mode):
            ctx.add_other(rel, "socket", mode=mode)
        else:
            ctx.add_other(rel, "unknown", mode=mode)

    def walk(self) -> None:
        seen: set[int] = {2}
        stack: list[tuple[int, str, int]] = [(2, "", 0)]
        while stack:
            ino, prefix, depth = stack.pop()
            try:
                entries = self.dir_entries(ino)
            except LimitExceeded:
                raise
            except Exception as ex:  # noqa: BLE001
                self.ctx.warn(f"ext directory {prefix or '/'} unreadable: {type(ex).__name__}: {ex}")
                continue
            for name_b, child in entries:
                self.ctx.check()
                if not name_b or name_b in (b".", b".."):
                    continue
                rel = _join(prefix, _decode(name_b))
                try:
                    self.add(child, rel, depth, stack, seen)
                except LimitExceeded:
                    raise
                except Exception as ex:  # noqa: BLE001
                    self.ctx.warn(f"ext entry {rel}: {type(ex).__name__}: {ex}")


# --------------------------------------------------------------------------- cramfs

CRAMFS_LE = b"\x45\x3d\xcd\x28"
CRAMFS_BE = b"\x28\xcd\x3d\x45"
CRAMFS_SIG = b"Compressed ROMFS"


class _CInode(NamedTuple):
    mode: int
    size: int
    namelen: int  # bytes of name field (already multiplied by 4)
    offset: int  # byte offset of data/children inside the image


def _cram_inode(buf: bytes, pos: int, e: str) -> _CInode:
    if pos < 0 or pos + 12 > len(buf):
        raise _Bad("cramfs inode header truncated")
    w1, w2, w3 = struct.unpack_from(e + "III", buf, pos)
    if e == "<":
        return _CInode(w1 & 0xFFFF, w2 & 0xFFFFFF, (w3 & 0x3F) * 4, (w3 >> 6) * 4)
    return _CInode(w1 >> 16, w2 >> 8, (w3 >> 26) * 4, (w3 & 0x3FFFFFF) * 4)


class Cramfs(Handler):
    name = "cramfs"
    fmt = "cramfs"
    magics = [(0, CRAMFS_LE), (0, CRAMFS_BE)]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 76)
        if len(hdr) < 76 or hdr[16:32] != CRAMFS_SIG:
            return None
        e = "<" if hdr[:4] == CRAMFS_LE else ">"
        img_size = struct.unpack_from(e + "I", hdr, 4)[0]
        remaining = size - offset
        if img_size < 76 or remaining < 76:
            return None
        root = _cram_inode(hdr, 64, e)
        if not stat.S_ISDIR(root.mode):
            return None
        length = min(img_size, remaining)
        if root.offset + root.size > length:
            return None
        return self.match(offset, length, endian=e, size=img_size)

    def extract(self, src, offset, length, ctx, m):
        e = m.info.get("endian", "<")
        img_len = length if length is not None else max(0, os.path.getsize(src) - offset)
        with open(src, "rb") as f:
            region = _Region(f, offset, img_len)
            _run_guarded(ctx, "cramfs", _cramfs_walk, region, e, ctx)


def _cramfs_walk(R: _Region, e: str, ctx: ExtractContext) -> None:
    hdr = R.read(0, 76)
    img_size = struct.unpack_from(e + "I", hdr, 4)[0]
    ctx.meta["cramfs"] = {"endian": e, "size": img_size, "files": struct.unpack_from(e + "I", hdr, 44)[0]}
    ctx.consumed = min(img_size, R.size)
    root = _cram_inode(hdr, 64, e)
    seen: set[int] = set()
    stack: list[tuple[int, int, str, int]] = [(root.offset, root.size, "", 0)]
    while stack:
        doff, dsize, prefix, depth = stack.pop()
        if doff in seen:
            ctx.warn(f"cramfs directory loop at {prefix or '/'}")
            continue
        seen.add(doff)
        pos, end = doff, doff + dsize
        while pos + 12 <= end:
            ctx.check()
            try:
                ino = _cram_inode(R.read(pos, 12), 0, e)
                nxt = pos + 12 + ino.namelen
                raw_name = R.read(pos + 12, ino.namelen) if ino.namelen else b""
            except _Bad as ex:
                ctx.warn(f"cramfs entry at {pos:#x}: {ex}")
                break
            name = raw_name.split(b"\x00", 1)[0]
            if not name:
                ctx.warn(f"unnamed cramfs entry at {pos:#x}")
            else:
                rel = _join(prefix, _decode(name))
                try:
                    _cramfs_entry(R, e, ctx, ino, rel, depth, stack)
                except LimitExceeded:
                    raise
                except (_Bad, OSError, ValueError, IndexError, struct.error, zlib.error) as ex:
                    ctx.warn(f"cramfs {rel}: {ex}")
            pos = nxt


def _cramfs_entry(R: _Region, e: str, ctx: ExtractContext, ino: _CInode, rel: str, depth: int,
                  stack: list) -> None:
    mode = ino.mode & 0xFFFF
    if stat.S_ISDIR(ino.mode):
        ctx.add_dir(rel, mode=mode)
        if ino.size:
            if depth + 1 < MAX_DIR_DEPTH:
                stack.append((ino.offset, ino.size, rel, depth + 1))
            else:
                ctx.warn(f"cramfs directory depth limit at {rel}")
    elif stat.S_ISREG(ino.mode):
        ctx.add_file(rel, _GenReader(_cramfs_blocks(R, e, ctx, ino)), mode=mode)
    elif stat.S_ISLNK(ino.mode):
        target = b"".join(_cramfs_blocks(R, e, ctx, ino))[:4096]
        ctx.add_symlink(rel, target, mode=mode)
    elif stat.S_ISCHR(ino.mode) or stat.S_ISBLK(ino.mode):
        ctx.add_other(rel, "device", mode=mode)
    elif stat.S_ISFIFO(ino.mode):
        ctx.add_other(rel, "fifo", mode=mode)
    elif stat.S_ISSOCK(ino.mode):
        ctx.add_other(rel, "socket", mode=mode)
    else:
        ctx.add_other(rel, "unknown", mode=mode)


def _cramfs_blocks(R: _Region, e: str, ctx: ExtractContext, ino: _CInode) -> Iterator[bytes]:
    nblocks = (ino.size + PAGE - 1) // PAGE
    if nblocks == 0:
        return
    ptrs = struct.unpack(e + f"{nblocks}I", R.read(ino.offset, 4 * nblocks))
    start = ino.offset + 4 * nblocks
    left = ino.size
    for i, p in enumerate(ptrs):
        ctx.check()
        if p & 0x40000000:
            raise _Bad("direct-pointer cramfs blocks are not supported")
        end = p & 0x7FFFFFFF
        if end < start or end > R.size:
            raise _Bad(f"block {i} range {start:#x}..{end:#x} is outside the image")
        raw = R.read(start, end - start)
        start = end
        if p & 0x80000000:
            data = raw
        else:
            try:
                data = zlib.decompressobj().decompress(raw, PAGE)
            except zlib.error as ex:
                raise _Bad(f"block {i} does not inflate: {ex}") from ex
        take = data[:left]
        left -= len(take)
        yield take
        if left <= 0:
            return


# --------------------------------------------------------------------------- romfs

ROMFS_MAGIC = b"-rom1fs-"
RF_HARD, RF_DIR, RF_REG, RF_LNK, RF_BLK, RF_CHR, RF_SCK, RF_FIFO = range(8)


class _RHdr(NamedTuple):
    nxt: int  # offset of the next sibling header (0 = none)
    kind: int  # RF_* type from the low bits of the link word
    executable: bool
    spec: int  # first child (dirs), target header (hard links), device number (devices)
    size: int
    name: bytes
    data: int  # where a regular file or symlink's bytes start: directly after the padded name


def _romfs_hdr(R: _Region, pos: int) -> _RHdr:
    if pos & 15 or pos < 0 or pos + 16 > R.size:
        raise _Bad(f"bad romfs header offset {pos:#x}")
    raw_next, spec, size = struct.unpack(">III", R.read(pos, 12))
    raw_name = R.avail(pos + 16, 240)
    if b"\x00" not in raw_name:
        raise _Bad(f"romfs name at {pos:#x} is not terminated")
    name = raw_name.split(b"\x00", 1)[0]
    data = pos + 16 + ((len(name) + 1 + 15) & ~15)
    return _RHdr(raw_next & ~15, raw_next & 7, bool(raw_next & 8), spec, size, name, data)


class Romfs(Handler):
    name = "romfs"
    fmt = "romfs"
    magics = [(0, ROMFS_MAGIC)]
    is_filesystem = True
    priority = 55

    def probe(self, f, offset, size):
        remaining = size - offset
        if remaining < 32:
            return None
        hdr = read_at(f, offset, min(512, remaining))
        if len(hdr) < 32 or hdr[:8] != ROMFS_MAGIC:
            return None
        full = struct.unpack_from(">I", hdr, 8)[0]
        if full < 32:
            return None
        n = min(512, full, len(hdr)) & ~3
        if n < 16 or (sum(struct.unpack_from(f">{n // 4}I", hdr, 0)) & 0xFFFFFFFF) != 0:
            return None
        name_end = hdr.find(b"\x00", 16, min(len(hdr), 16 + 240))
        if name_end < 0:
            return None
        first = (name_end + 16) & ~15
        if first + 16 > min(full, remaining):
            return None
        return self.match(offset, min(full, remaining), size=full)

    def extract(self, src, offset, length, ctx, m):
        img_len = length if length is not None else max(0, os.path.getsize(src) - offset)
        with open(src, "rb") as f:
            region = _Region(f, offset, img_len)
            _run_guarded(ctx, "romfs", _romfs_walk, region, ctx)


def _romfs_walk(R: _Region, ctx: ExtractContext) -> None:
    head = R.read(0, 16)
    full = struct.unpack_from(">I", head, 8)[0]
    if full >= 32:
        R.size = min(R.size, full)
    name_bytes = R.avail(16, 240).split(b"\x00", 1)[0]
    root_pos = (16 + len(name_bytes) + 1 + 15) & ~15
    root = _romfs_hdr(R, root_pos)
    ctx.meta["romfs"] = {"size": full, "volume": _decode(name_bytes)}
    ctx.consumed = R.size
    seen: set[int] = set()
    # A directory's child chain starts at its own "." entry, which points back at the directory header.
    stack: list[tuple[int, str, int]] = [(root.spec, "", 0)]
    while stack:
        first, prefix, depth = stack.pop()
        pos = first
        while pos:
            ctx.check()
            if pos in seen:
                ctx.warn(f"romfs header loop at {pos:#x}")
                break
            seen.add(pos)
            h = _romfs_hdr(R, pos)
            if h.name in (b".", b".."):
                pass  # directory self/parent links carry no content of their own
            elif h.name:
                rel = _join(prefix, _decode(h.name))
                try:
                    _romfs_entry(R, ctx, h, rel, depth, stack)
                except LimitExceeded:
                    raise
                except (_Bad, OSError, ValueError, IndexError, struct.error) as ex:
                    ctx.warn(f"romfs {rel}: {ex}")
            else:
                ctx.warn(f"unnamed romfs entry at {pos:#x}")
            if h.nxt and h.nxt <= pos:
                ctx.warn(f"romfs sibling chain goes backwards at {pos:#x}")
                break
            pos = h.nxt


def _romfs_entry(R: _Region, ctx: ExtractContext, h: _RHdr, rel: str, depth: int, stack: list) -> None:
    kind, spec, size, data, executable = h.kind, h.spec, h.size, h.data, h.executable
    if kind == RF_HARD:
        target = _romfs_hdr(R, spec)
        if target.kind in (RF_HARD, RF_DIR):
            ctx.warn(f"romfs {rel}: unsupported hard link target")
            return
        kind, spec, size, data = target.kind, target.spec, target.size, target.data
    mode = 0o755 if executable else 0o644
    if kind == RF_DIR:
        ctx.add_dir(rel)
        if spec:
            if depth + 1 < MAX_DIR_DEPTH:
                stack.append((spec, rel, depth + 1))
            else:
                ctx.warn(f"romfs directory depth limit at {rel}")
    elif kind == RF_REG:
        ctx.add_file(rel, _GenReader(_romfs_chunks(R, data, size)), mode=mode)
    elif kind == RF_LNK:
        ctx.add_symlink(rel, R.read(data, min(size, 4096)))
    elif kind in (RF_BLK, RF_CHR):
        ctx.add_other(rel, "device")
    elif kind == RF_SCK:
        ctx.add_other(rel, "socket")
    elif kind == RF_FIFO:
        ctx.add_other(rel, "fifo")
    else:
        ctx.add_other(rel, "unknown")


def _romfs_chunks(R: _Region, start: int, size: int) -> Iterator[bytes]:
    pos = 0
    while pos < size:
        n = min(CHUNK, size - pos)
        yield R.read(start + pos, n)
        pos += n


HANDLERS = [Squashfs, SquashfsLegacy, Ext, Cramfs, Romfs]
