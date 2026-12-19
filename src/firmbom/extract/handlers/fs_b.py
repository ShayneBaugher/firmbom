"""Filesystem handlers: jffs2, UBI, UBIFS, FAT12/16/32, ISO9660 and yaffs2.

jffs2, UBI and UBIFS parse with pure Python or the ``ubi_reader`` library and run
isolated; FAT and yaffs2 are pure Python; ISO9660 uses ``pycdlib``. All handlers
bounds-check every length and offset they read from the image, cap loops and
counts, and never raise anything but NotThisFormat or LimitExceeded out of
``extract``.
"""

from __future__ import annotations

import binascii
import contextlib
import io
import re
import stat
import struct
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Iterator

from ..base import ExtractContext, Handler, LimitExceeded, Match, NotThisFormat, Window, read_at
from . import fs3_fat

MAX_ITEMS = 500_000  # entries per container (directory entries, inode/dirent nodes)
MAX_DEPTH = 64
MAX_DIR_BYTES = 16 << 20


def _quiet():
    """Silence ubi_reader's print-based logging while its code runs."""
    return contextlib.redirect_stdout(io.StringIO())


# ============================================================================ jffs2
JFFS2_LE = b"\x85\x19"
JFFS2_BE = b"\x19\x85"
_J_DIRENT = 0xE001
_J_INODE = 0xE002
_J_NODE_TYPES = {0xE001, 0xE002, 0x2003, 0x2004, 0x2006}  # dirent, inode, cleanmarker, padding, summary
_J_MAX_NODE = 1 << 24
_J_MAX_NODES = 2_000_000
_J_MAX_BAD_RUN = 1 << 16  # typed magic candidates in a row that fail their header: 256 KiB of such noise ends the walk
# a lookahead, so that overlapping matches are all reported: "\x85\x19" at p and "\x19\x85" at p+1 both count
# (a plain alternation consumes the first, and a node that begins right after a stray byte pair was lost)
# and the node type must be one of _J_NODE_TYPES (a run of bare magic bytes then yields one candidate per 4 bytes at most)
_J_MAGIC_RE = re.compile(b"(?=\x85\x19(?:\x01\xe0|\x02\xe0|\x03\x20|\x04\x20|\x06\x20)"
                         b"|\x19\x85(?:\xe0[\x01\x02]|\x20[\x03\x04\x06]))", re.S)
_J_DIRENT_FMT = "HHIIIIIIBB2sII"  # 40 bytes; node_crc at 32, name_crc at 36
_J_INODE_FMT = "HHIIIIIHHIIIIIIIBBHII"  # 68 bytes; node_crc at 64, data_crc at 60
_J_INODE_SZ = 68
_J_COMPR_NONE, _J_COMPR_ZERO, _J_COMPR_RTIME, _J_COMPR_RUBIN = 0, 1, 2, 3
_J_COMPR_COPY, _J_COMPR_DYNRUBIN, _J_COMPR_ZLIB, _J_COMPR_LZO = 4, 5, 6, 7
_J_COMPR_LZMA, _J_COMPR_LZMA_NOSIZE = 8, 0x15


def _j_crc(data: bytes) -> int:
    """jffs2's node CRC (matches jefferson's mtd_crc)."""
    return (binascii.crc32(data, -1) ^ -1) & 0xFFFFFFFF


def _j_pad4(n: int) -> int:
    return (n + 3) & ~3


def _j_header(hdr: bytes) -> tuple[str, int, int] | None:
    """Validate a 12-byte node header. Returns (struct endian, nodetype, totlen) or None."""
    if len(hdr) < 12:
        return None
    if hdr[:2] == JFFS2_LE:
        e = "<"
    elif hdr[:2] == JFFS2_BE:
        e = ">"
    else:
        return None
    _magic, ntype, totlen, hcrc = struct.unpack_from(e + "HHII", hdr, 0)
    if ntype not in _J_NODE_TYPES or totlen < 12 or totlen > _J_MAX_NODE:
        return None
    if _j_crc(hdr[:8]) != hcrc:
        return None
    return e, ntype, totlen


def _j_candidate_headers(f: BinaryIO, pos: int, end: int) -> Iterator[tuple[int, bytes]]:
    """(offset, the 12 bytes there) of jffs2 magic bytes in [pos, end), read in 1 MiB chunks (the header comes from the
    chunk, so a long run of magic bytes costs a slice and a CRC per candidate, not a seek and a read)."""
    while pos + 12 <= end:
        f.seek(pos)
        buf = f.read(min(1 << 20, end - pos))
        if len(buf) < 12:
            return
        more = pos + len(buf) < end
        stop = len(buf) - 11 if more else len(buf)
        for m in _J_MAGIC_RE.finditer(buf):
            s = m.start()
            if s >= stop:
                break
            yield pos + s, buf[s:s + 12]
        if not more:
            return
        pos += stop


def _j_candidates(f: BinaryIO, pos: int, end: int) -> Iterator[int]:
    """Offsets of jffs2 magic bytes in [pos, end), read in 1 MiB chunks."""
    for p, _hdr in _j_candidate_headers(f, pos, end):
        yield p


def _j_nodes(f: BinaryIO, start: int, end: int, stop_gap: int | None = None,
             check=None) -> Iterator[tuple[int, str, int, int]]:
    """Yield (pos, endian, nodetype, totlen) for every valid, non-overlapping node in [start, end).

    With ``stop_gap`` the walk ends at the first magic candidate (valid or not) that lies more than that many bytes
    behind the end of the last node: whatever follows is a later volume or noise, and the caller wants only the end of
    this one."""
    last_end = start
    seen = bad = 0
    for pos, hdr in _j_candidate_headers(f, start, end):
        if stop_gap is not None and pos - last_end > stop_gap:
            return
        seen += 1
        if check is not None and not seen & 0xFFFF:
            check()  # candidates that are not nodes yield nothing: keep the scan's time limit working
        if pos < last_end:
            continue
        info = _j_header(hdr)
        if info is None:
            bad += 1
            if bad > _J_MAX_BAD_RUN:  # the work is bounded, not only the time: this is not a volume any more
                return
            continue
        bad = 0
        e, ntype, totlen = info
        if pos + totlen > end:
            continue
        last_end = pos + _j_pad4(totlen)
        yield pos, e, ntype, totlen


_J_TAIL_GAP = 1 << 20  # erased space this long ends the volume; JFFS2 images pad at the end, not in the middle


def _j_leading_end(f: BinaryIO, size: int) -> int | None:
    """Length of the JFFS2 volume at offset 0, or None when it runs to the end of the file.

    A volume followed by a long run of 0xFF or 0x00 and then other data is cut at its last node, so the
    data behind it (a UBI volume after the padding, for example) is left to the carver instead of being
    swallowed. A tail that is only padding keeps the whole file as before."""
    end = 0
    for pos, _e, _nt, totlen in _j_nodes(f, 0, size, _J_TAIL_GAP):
        if pos - end > _J_TAIL_GAP:
            break
        end = pos + _j_pad4(totlen)
    end = min(end, size)
    if end >= size:
        return None
    pos = end
    while pos < size:
        f.seek(pos)
        buf = f.read(min(1 << 20, size - pos))
        if not buf:
            break
        if buf.translate(None, b"\x00\xff"):
            return end  # something other than padding follows
        pos += len(buf)
    return None


def _j_decompress(compr: int, raw: bytes, dsize: int) -> bytes:
    if compr in (_J_COMPR_NONE, _J_COMPR_COPY):
        return raw[:dsize]
    if compr == _J_COMPR_ZERO:
        return b"\x00" * dsize
    if compr == _J_COMPR_ZLIB:
        return zlib.decompressobj().decompress(raw, dsize)[:dsize]
    if compr == _J_COMPR_RTIME:
        from jefferson.compression import rtime
        return rtime.decompress(raw, dsize)
    if compr == _J_COMPR_LZO:
        from lzallright import LZOCompressor
        return LZOCompressor.decompress(raw, output_size_hint=dsize)[:dsize]
    if compr == _J_COMPR_LZMA:
        from jefferson.compression import jffs2_lzma
        return jffs2_lzma.decompress(raw, dsize)
    if compr == _J_COMPR_LZMA_NOSIZE:
        from jefferson.compression import jffs2_lzma_nosize
        return jffs2_lzma_nosize.decompress(raw, dsize)
    if compr in (_J_COMPR_RUBIN, _J_COMPR_DYNRUBIN):
        raise NotImplementedError("rubin compression is not supported")
    raise NotImplementedError(f"compression type {compr}")


class Jffs2(Handler):
    name = "jffs2"
    fmt = "jffs2"
    magics = [(0, JFFS2_LE), (0, JFFS2_BE)]
    is_filesystem = True
    isolate = True
    priority = 60
    _ext: tuple[Any, int, int] | None = None  # cached (file, start, end) of the last scanned extent

    def probe(self, f, offset, size):
        # Require four contiguous valid nodes: random data almost never produces that.
        pos = offset
        for i in range(4):
            if pos + 12 > size:
                return None
            f.seek(pos)
            info = _j_header(f.read(12))
            if info is None:
                return None
            _e, _nt, totlen = info
            if pos + totlen > size:
                return None
            pos += _j_pad4(totlen)
        if offset == 0:
            end = _j_leading_end(f, size)
            return self.match(offset, end)
        fname = getattr(f, "name", None)
        cached = self._ext
        if cached is not None and cached[0] == fname and cached[1] <= offset < cached[2]:
            end = cached[2]
        else:
            end = offset
            for pos2, _e, _nt, totlen in _j_nodes(f, offset, size):
                end = pos2 + _j_pad4(totlen)
            end = min(end, size)
            self._ext = (fname, offset, end)
        return self.match(offset, end - offset)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            dirents: dict[tuple[int, bytes], tuple[int, int]] = {}  # (pino, name) -> (version, ino)
            metas: dict[int, tuple[int, int, int]] = {}  # ino -> (version, mode, isize)
            datas: dict[int, list[tuple[int, int, int, int, int, int, int]]] = {}
            nodes = 0
            for pos, e, ntype, totlen in _j_nodes(f, offset, end, check=ctx.check):
                ctx.check()
                nodes += 1
                if nodes > _J_MAX_NODES:
                    ctx.warn("jffs2: node limit reached")
                    break
                if ntype == _J_DIRENT:
                    f.seek(pos)
                    hdr = f.read(min(totlen, 40 + 256))
                    if len(hdr) < 40:
                        continue
                    fl = struct.unpack_from(e + _J_DIRENT_FMT, hdr, 0)
                    # fields: magic, nodetype, totlen, hdr_crc, pino, version, ino, mctime, nsize, type, unused, node_crc, name_crc
                    pino, version, ino, nsize = fl[4], fl[5], fl[6], fl[8]
                    if 40 + nsize > totlen or len(hdr) < 40 + nsize:
                        continue
                    if _j_crc(hdr[:32]) != fl[11]:
                        continue
                    name = hdr[40:40 + nsize]
                    if _j_crc(name) != fl[12] or not name or name in (b".", b".."):
                        continue
                    cur = dirents.get((pino, name))
                    if cur is None or version > cur[0]:
                        dirents[(pino, name)] = (version, ino)
                elif ntype == _J_INODE:
                    f.seek(pos)
                    hdr = f.read(_J_INODE_SZ)
                    if len(hdr) < _J_INODE_SZ:
                        continue
                    fl = struct.unpack_from(e + _J_INODE_FMT, hdr, 0)
                    # fields: magic, nodetype, totlen, hdr_crc, ino, version, mode, uid, gid,
                    # isize, atime, mtime, ctime, offset, csize, dsize, compr, usercompr, flags, data_crc, node_crc
                    ino, version, mode, isize = fl[4], fl[5], fl[6], fl[9]
                    doff, csize, dsize = fl[13], fl[14], fl[15]
                    compr, data_crc, node_crc = fl[16], fl[19], fl[20]
                    if _j_crc(hdr[:60]) != node_crc:
                        continue
                    cur = metas.get(ino)
                    if cur is None or version > cur[0]:
                        metas[ino] = (version, mode, isize)
                    if _J_INODE_SZ + csize > totlen or dsize > (1 << 24):
                        continue
                    if dsize == 0 and compr != _J_COMPR_ZERO:
                        continue
                    datas.setdefault(ino, []).append((version, doff, dsize, compr, pos + _J_INODE_SZ, csize, data_crc))
            if not metas and not dirents:
                raise NotThisFormat("no jffs2 nodes")
            ctx.meta["jffs2_nodes"] = nodes
            ctx.meta["jffs2_endian"] = "little" if _first_endian(f, offset) == "<" else "big"

            children: dict[int, list[tuple[bytes, int]]] = {}
            for (pino, name), (_ver, ino) in dirents.items():
                if ino == 0:
                    continue
                children.setdefault(pino, []).append((name, ino))

            self._emit(f, ctx, children, metas, datas)

    def _emit(self, f, ctx, children, metas, datas):
        stack: list[tuple[int, str, int]] = [(1, "", 0)]
        seen: set[int] = set()
        count = 0
        while stack:
            ctx.check()
            dino, prefix, depth = stack.pop()
            if dino in seen:
                continue
            seen.add(dino)
            if depth > MAX_DEPTH:
                ctx.warn("jffs2: directory depth limit")
                continue
            for name, cino in children.get(dino, ()):
                count += 1
                if count > MAX_ITEMS:
                    ctx.warn("jffs2: entry limit reached")
                    return
                ctx.check()
                sname = name.decode("utf-8", "surrogateescape")
                rel = f"{prefix}/{sname}" if prefix else sname
                meta = metas.get(cino)
                if meta is None:
                    ctx.warn(f"jffs2: no inode for {rel}")
                    continue
                _ver, mode, isize = meta
                kind = stat.S_IFMT(mode)
                try:
                    if stat.S_ISDIR(kind):
                        ctx.add_dir(rel, mode=mode)
                        stack.append((cino, rel, depth + 1))
                    elif stat.S_ISLNK(kind):
                        target = self._read_all(f, datas.get(cino, []), 4096, ctx)
                        ctx.add_symlink(rel, target)
                    elif stat.S_ISREG(kind):
                        if isize > ctx.limits.max_file_bytes:
                            ctx.warn(f"jffs2: {rel} exceeds the file size limit")
                            continue
                        tmp = ctx.tempdir() / "file.bin"
                        self._assemble(f, ctx, datas.get(cino, []), isize, tmp)
                        ctx.add_file(rel, tmp, mode=mode)
                    elif stat.S_ISCHR(kind) or stat.S_ISBLK(kind):
                        ctx.add_other(rel, "device", mode=mode)
                    elif stat.S_ISFIFO(kind):
                        ctx.add_other(rel, "fifo", mode=mode)
                    elif stat.S_ISSOCK(kind):
                        ctx.add_other(rel, "socket", mode=mode)
                    else:
                        ctx.warn(f"jffs2: unknown mode {mode:o} for {rel}")
                except LimitExceeded:
                    raise
                except Exception as e:  # noqa: BLE001 - one bad file never stops the tree
                    ctx.warn(f"jffs2: {rel}: {type(e).__name__}: {e}")

    def _read_all(self, f, nodes, cap, ctx) -> str:
        buf = bytearray()
        for version, off, dsize, compr, dpos, csize, data_crc in sorted(nodes):
            data = self._node_data(f, ctx, dpos, csize, data_crc, compr, dsize)
            if data is None or off >= cap:  # a node past the cap adds nothing; its offset may be crafted (4 GiB)
                continue
            if off > len(buf):
                buf.extend(b"\x00" * (off - len(buf)))
            buf[off:off + len(data)] = data
            if len(buf) > cap:
                break
        return bytes(buf[:cap]).decode("utf-8", "surrogateescape")

    def _node_data(self, f, ctx, dpos, csize, data_crc, compr, dsize):
        f.seek(dpos)
        raw = f.read(csize)
        if len(raw) != csize:
            ctx.warn("jffs2: truncated data node")
            return None
        if _j_crc(raw) != data_crc:
            ctx.warn("jffs2: data CRC mismatch, node skipped")
            return None
        try:
            return _j_decompress(compr, raw, dsize)
        except NotImplementedError as e:
            ctx.warn(f"jffs2: {e}")
        except Exception as e:  # noqa: BLE001 - bad compressed payload
            ctx.warn(f"jffs2: decompression failed: {type(e).__name__}")
        return None

    def _assemble(self, f, ctx, nodes, isize, tmp: Path) -> None:
        with open(tmp, "wb") as out:
            for version, off, dsize, compr, dpos, csize, data_crc in sorted(nodes):
                ctx.check()
                if off >= isize:
                    continue
                data = self._node_data(f, ctx, dpos, csize, data_crc, compr, dsize)
                if data is None:
                    continue
                data = data[: max(0, isize - off)]
                out.seek(off)
                out.write(data)
            out.truncate(isize)


def _first_endian(f, offset: int) -> str:
    f.seek(offset)
    return "<" if f.read(2) == JFFS2_LE else ">"


# ============================================================================== UBI
UBI_EC_MAGIC = b"UBI#"
UBI_VID_MAGIC = b"UBI!"
_PEB_CANDIDATES = [1 << k for k in range(12, 23)]  # 4 KiB .. 4 MiB erase blocks


def _ubi_ec_ok(buf: bytes) -> bool:
    if len(buf) < 64 or buf[:4] != UBI_EC_MAGIC or buf[4] != 1:
        return False
    hdr_crc = struct.unpack_from(">I", buf, 60)[0]
    return (~zlib.crc32(buf[:60])) & 0xFFFFFFFF == hdr_crc


def _ubi_guess_peb(f: BinaryIO, offset: int, end: int) -> int | None:
    """Pick the erase block size whose consecutive blocks all start with a valid EC header."""
    best, best_n = None, 0
    for peb in _PEB_CANDIDATES:
        n = 0
        for i in range(8):
            pos = offset + i * peb
            if pos + 64 > end:
                break
            f.seek(pos)
            if not _ubi_ec_ok(f.read(64)):
                break
            n += 1
        if n > best_n:
            best, best_n = peb, n
    return best if best_n >= 1 else None


def _ubi_run_end(f, offset: int, size: int, peb: int) -> int:
    """End of the run of erase blocks that starts at ``offset``: every block is a valid UBI erase-counter header
    (or erased, all 0xFF); the run ends at the first block that is neither, or at the end of the data. The run's
    last block is the last one with a valid header, so trailing erased blocks are not counted."""
    end = offset
    i = 0
    while True:
        pos = offset + i * peb
        if pos + 64 > size or i > size // peb + 1:
            break
        f.seek(pos)
        blk = f.read(64)
        if _ubi_ec_ok(blk):
            end = pos + peb
        elif blk != b"\xff" * 64:
            break
        i += 1
    return min(end, size)


class Ubi(Handler):
    """UBI image (erase-counter headers, volume table in the data): the image is the run of consecutive erase
    blocks that carry a valid erase-counter header with the "UBI!" volume header at its ``vid_off``.

    The probe returns that run's length. Without it, the carver saw one candidate per erase block and cut the
    image into one-block regions (none of which holds a volume). The run is cached per probe target, so the
    carver's candidates inside one run cost one walk, not one walk each."""

    name = "ubi"
    fmt = "ubi"
    magics = [(0, UBI_EC_MAGIC)]
    is_filesystem = False
    isolate = True
    priority = 60

    def __init__(self) -> None:
        self._run: tuple[Any, int, int, int, int] | None = None  # (file key, size, peb, start, end)

    def probe(self, f, offset, size):
        ec = read_at(f, offset, 64)
        if not _ubi_ec_ok(ec):
            return None
        vid_off, data_off = struct.unpack_from(">II", ec, 16)
        if not (64 <= vid_off < data_off <= (1 << 16)):
            return None
        if read_at(f, offset + vid_off, 4) != UBI_VID_MAGIC:
            return None
        peb = _ubi_guess_peb(f, offset, size)
        if peb is None:
            return self.match(offset, None)
        key = (getattr(f, "name", None) or id(f), size, peb)
        run = self._run  # read once: the cache may be replaced by another probe between two reads
        if run and run[:3] == key and run[3] <= offset < run[4]:
            end = run[4]
        else:
            end = _ubi_run_end(f, offset, size, peb)
            self._run = (*key, offset, end)
        if end - offset < 2 * peb:  # a single block is not an image of its own: keep the old open-ended match
            return self.match(offset, None)
        return self.match(offset, end - offset)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        from ubireader import settings
        from ubireader.ubi import ubi as UbiImage

        settings.warn_only_block_read_errors = True
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            peb = _ubi_guess_peb(f, offset, end)
        if peb is None:
            raise NotThisFormat("no UBI erase block headers")
        ufile = None
        try:
            with _quiet():
                ufile = _ubi_file(str(src), peb, offset, end)
                obj = UbiImage(ufile)
        except (Exception, SystemExit) as e:  # ubi_reader calls sys.exit on fatal errors
            if ufile is not None:
                ufile.close()
            raise NotThisFormat(f"ubi_reader: {type(e).__name__}: {e}")
        try:
            ctx.meta["peb_size"] = peb
            ctx.meta["leb_size"] = int(obj.leb_size)
            ctx.meta["images"] = len(obj.images)
            multi = len(obj.images) > 1
            vols = 0
            for img in obj.images:
                for vname, vol in img.volumes.items():
                    ctx.check()
                    name = _ubi_name(vname)
                    prefix = f"image{img.image_seq}_" if multi else ""
                    tmp = ctx.tempdir() / f"vol{vols}.bin"
                    try:
                        with _quiet(), open(tmp, "wb") as out:
                            for chunk in vol.reader(obj):
                                ctx.check()
                                out.write(chunk)
                    except LimitExceeded:
                        raise
                    except (Exception, SystemExit) as e:  # noqa: BLE001
                        ctx.warn(f"ubi volume {name}: {type(e).__name__}: {e}")
                        continue
                    ctx.add_file(f"{prefix}{name}.ubivol", tmp, meta={"ubi_volume": name})
                    vols += 1
            if vols == 0:
                raise NotThisFormat("no UBI volumes")
        finally:
            ufile.close()


_BOUNDED_UBI_FILE: Any = None
UBIFS_SEEK_FLOOR = 2_000  # seeks every UBIFS image may use, whatever its size (see BoundedUbiFile)
# The smallest node the index can reference: a 24-byte common header plus a 24-byte data-node header. A valid index is
# a tree of distinct, non-overlapping nodes, so its walk seeks at most once per this many bytes of image; a walk past
# that revisits nodes (a cyclic or shared index, which made the recursive walk exponential).
UBIFS_MIN_NODE_BYTES = 48


def _ubi_file(path: str, block_size: int, start: int, end: int | None) -> Any:
    """ubi_reader's file object, with reads clipped to the region's end. ubi_reader reads lengths straight from
    headers (the master node's ``len - 8``): Python's read(n) allocates n bytes up front, so a damaged 32-bit
    length cost up to 4 GiB of memory for a 1.6 MB image."""
    global _BOUNDED_UBI_FILE
    if _BOUNDED_UBI_FILE is None:
        from ubireader.ubi_io import ubi_file

        class BoundedUbiFile(ubi_file):
            def __init__(self, path, block_size, start, end):
                super().__init__(path, block_size, start, end)
                # ubireader's master-node walk steps by each node's declared length. A length below 8 makes it seek
                # backwards or to the same place, and a negative read length reads the whole rest of the file: the
                # walk never ends (2 MiB inputs ran for minutes). A real image needs about one seek per 4 KiB (a 200 KiB
                # UBIFS seed takes 45), so the budget is one seek per 256 bytes plus a floor: 60x a real image, and past
                # it the image is not UBIFS. The budget covers that master-node walk (the UbifsImage constructor) only:
                # Ubifs.extract replaces it with set_seek_budget for the index walk and lifts it for the file data.
                self._image_bytes = Path(path).stat().st_size
                self._seek_budget: int | None = self._image_bytes // 256 + UBIFS_SEEK_FLOOR
                self._seek_what = "UBIFS node walk exceeds its seek budget (malformed node lengths)"
                self._seeks = 0

            def set_seek_budget(self, budget: int | None, what: str = "") -> None:
                """Start a new seek budget (None: unbounded), counted from zero."""
                self._seek_budget = budget
                self._seeks = 0
                if what:
                    self._seek_what = what

            def seek(self, offset: int) -> None:
                self._seeks += 1
                if self._seek_budget is not None and self._seeks > self._seek_budget:
                    raise NotThisFormat(self._seek_what)
                super().seek(offset)

            def read(self, size: int) -> bytes:
                if size is not None and size < 0:
                    return b""  # a negative length is no read: it must not mean "the rest of the image"
                left = max(0, self._end_offset - self.tell())
                return super().read(left if size is None else min(size, left))
        _BOUNDED_UBI_FILE = BoundedUbiFile
    return _BOUNDED_UBI_FILE(path, block_size, start, end)


def _ubi_name(vname: Any) -> str:
    s = vname.decode("utf-8", "replace") if isinstance(vname, (bytes, bytearray)) else str(vname)
    s = s.replace("/", "_").replace("\\", "_").replace("\x00", "").strip()
    return s or "volume"


# ============================================================================ UBIFS
UBIFS_MAGIC = b"\x31\x18\x10\x06"


def _ubifs_sb(buf: bytes) -> Any | None:
    """Parse and sanity-check a superblock node from the start of a LEB 0 buffer."""
    from ubireader.ubifs import nodes
    from ubireader.ubifs.defines import UBIFS_COMMON_HDR_SZ, UBIFS_SB_NODE, UBIFS_SB_NODE_SZ

    if len(buf) < UBIFS_COMMON_HDR_SZ + UBIFS_SB_NODE_SZ or buf[:4] != UBIFS_MAGIC:
        return None
    if buf[20] != UBIFS_SB_NODE:
        return None
    ln = struct.unpack_from("<I", buf, 16)[0]
    if ln < UBIFS_COMMON_HDR_SZ or ln > len(buf):
        return None
    if (~zlib.crc32(buf[8:ln])) & 0xFFFFFFFF != struct.unpack_from("<I", buf, 4)[0]:
        return None
    sb = nodes.sb_node(buf[UBIFS_COMMON_HDR_SZ:UBIFS_COMMON_HDR_SZ + UBIFS_SB_NODE_SZ])
    if not (4096 <= sb.leb_size <= (1 << 24)) or sb.min_io_size <= 0:
        return None
    if sb.leb_cnt <= 0 or sb.max_leb_cnt < sb.leb_cnt:
        return None
    return sb


UBIFS_HOLE_RATIO = 64  # a file may be this many times larger than its stored blocks (holes, the size field) ...
UBIFS_HOLE_SLACK = 16 << 20  # ... or this much larger, whichever is more


def _ubifs_block(ctype: int, data: bytes, size: int) -> bytes:
    """One data node's contents, never more than UBIFS_BLOCK_SIZE (the format's block size) whatever its
    header claims: ubi_reader's own decompress trusts the claimed size and the stream."""
    from ubireader.ubifs.defines import UBIFS_BLOCK_SIZE, UBIFS_COMPR_LZO, UBIFS_COMPR_NONE, UBIFS_COMPR_ZLIB

    want = max(0, min(size, UBIFS_BLOCK_SIZE))
    if ctype == UBIFS_COMPR_NONE:
        return data[:want]
    if ctype == UBIFS_COMPR_ZLIB:
        return zlib.decompressobj(-11).decompress(data, want)
    if ctype == UBIFS_COMPR_LZO:
        from lzallright import LZOCompressor
        return LZOCompressor.decompress(data, output_size_hint=want)[:want]
    import zstandard  # UBIFS_COMPR_ZSTD
    with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data)) as r:
        return r.read(want)


def _ubifs_write_file(uf, inode, inodes, rel: str, out: Path, ctx: ExtractContext) -> None:
    """Write a regular file's data nodes straight to ``out``, block by block, instead of ubi_reader's
    process_reg_file, which builds the file in memory, zero-fills every missing block and the size the inode
    claims (a damaged key or size field made it allocate gigabytes) and then copies it. Holes and the tail are
    left to the file system (seek/truncate); the result is bounded by UBIFS_HOLE_SLACK or UBIFS_HOLE_RATIO
    times the stored data, with a warning when the inode claims more."""
    from ubireader.ubifs.defines import UBIFS_BLOCK_SIZE, UBIFS_DATA_KEY, UBIFS_S_KEY_BLOCK_BITS

    start_key = UBIFS_DATA_KEY << UBIFS_S_KEY_BLOCK_BITS
    nodes = sorted(inode.get("data") or [], key=lambda x: x.key["khash"])
    cap = min(ctx.limits.max_file_bytes,
              max(UBIFS_HOLE_SLACK, UBIFS_HOLE_RATIO * UBIFS_BLOCK_SIZE * len(nodes)))
    end = 0
    with open(out, "wb") as f:
        for node in nodes:
            ctx.check()
            pos = (node.key["khash"] - start_key) * UBIFS_BLOCK_SIZE
            if pos < 0:
                continue
            if pos >= cap:
                ctx.warn(f"ubifs: {rel}: a data block lies beyond {cap} bytes; the rest of the file is not extracted")
                break
            try:
                uf.file.seek(node.offset)
                raw = uf.file.read(min(int(node.compr_len), 2 * UBIFS_BLOCK_SIZE + 64))
                if uf.master_key is not None:
                    from ubireader.ubifs.decrypt import datablock_decrypt, derive_key_from_nonce, lookup_inode_nonce
                    key = derive_key_from_nonce(uf.master_key, lookup_inode_nonce(inodes, inode))
                    raw = datablock_decrypt(key, struct.pack("<QQ", node.key["khash"] - start_key, 0), raw)
                    raw = raw[:node.plaintext_size]
                block = _ubifs_block(node.compr_type, raw, int(node.size))
            except (NotThisFormat, LimitExceeded):
                raise  # a verdict on the whole image or a scan limit, not one damaged block
            except Exception as e:  # noqa: BLE001 - one damaged block; ubi_reader also carries on
                ctx.warn(f"ubifs: {rel}: block at {pos}: {type(e).__name__}: {e}"[:300])
                continue
            f.seek(pos)
            f.write(block)
            end = max(end, pos + len(block))
        ino = inode.get("ino")
        size = int(getattr(ino, "size", 0) or 0) if ino is not None else end  # the inode's size is the file's
        if size > cap:
            ctx.warn(f"ubifs: {rel}: inode size {size} is beyond the {cap} bytes its data supports; truncated")
            size = cap
        f.truncate(max(size, 0))


class Ubifs(Handler):
    name = "ubifs"
    fmt = "ubifs"
    magics = [(0, UBIFS_MAGIC)]
    is_filesystem = True
    isolate = True
    priority = 60

    @staticmethod
    def _node_plausible(hdr: bytes, whole: bytes) -> bool:
        """The common header of a superblock node (magic, node type 6, its length, the CRC over it), tested before
        ubi_reader is imported: that import pulls in the cryptography package, which takes seconds to load, and a
        file that merely starts with the four magic bytes must not cost that."""
        if len(hdr) < 24 or hdr[:4] != UBIFS_MAGIC or hdr[20] != 6:
            return False
        ln = struct.unpack_from("<I", hdr, 16)[0]
        if not 24 <= ln <= 8192 or len(whole) < ln:
            return False
        return (~zlib.crc32(whole[8:ln])) & 0xFFFFFFFF == struct.unpack_from("<I", hdr, 4)[0]

    def probe(self, f, offset, size):
        head = read_at(f, offset, 8192)
        if not self._node_plausible(head[:24], head):
            return None
        from ubireader.ubifs.defines import UBIFS_COMMON_HDR_SZ, UBIFS_SB_NODE_SZ

        buf = read_at(f, offset, UBIFS_COMMON_HDR_SZ + UBIFS_SB_NODE_SZ)
        sb = _ubifs_sb(buf)
        if sb is None:
            return None
        if offset == 0:
            return self.match(offset, None, leb_size=sb.leb_size)
        length = sb.leb_cnt * sb.leb_size
        if offset + length > size:
            length = None
        return self.match(offset, length, leb_size=sb.leb_size)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        from ubireader import settings
        from ubireader.ubifs import ubifs as UbifsImage
        from ubireader.ubifs import walk
        from ubireader.ubifs.defines import UBIFS_COMMON_HDR_SZ, UBIFS_SB_NODE_SZ

        settings.warn_only_block_read_errors = True
        path = Path(src)
        if offset != 0 or length is not None:
            path = ctx.tempdir() / "region.bin"
            with open(src, "rb") as f, open(path, "wb") as out:
                f.seek(offset)
                left = length
                while left is None or left > 0:
                    want = 1 << 20 if left is None else min(1 << 20, left)
                    chunk = f.read(want)
                    if not chunk:
                        break
                    out.write(chunk)
                    if left is not None:
                        left -= len(chunk)
        with open(path, "rb") as f:
            sb = _ubifs_sb(f.read(UBIFS_COMMON_HDR_SZ + UBIFS_SB_NODE_SZ))
        if sb is None:
            raise NotThisFormat("bad UBIFS superblock")
        image_size = path.stat().st_size
        if not 0 < sb.leb_size <= image_size:
            # ubireader walks the master-node area in steps of each node's declared length: a logical erase block
            # larger than the image makes that walk run for hours (fuzzing found a 2 MiB input doing so)
            raise NotThisFormat(f"UBIFS logical erase block of {sb.leb_size} bytes is larger than the image")
        ctx.meta["leb_size"] = sb.leb_size
        ctx.meta["leb_count"] = sb.leb_cnt
        ufile = None
        inodes: dict[int, Any] = {}
        try:
            with _quiet():
                ufile = _ubi_file(str(path), sb.leb_size, 0, None)
                uf = UbifsImage(ufile)
                if uf.master_node is None:
                    raise NotThisFormat("no valid UBIFS master node")
                # the master-node budget ends with the constructor; the index walk gets one seek per smallest node
                # (a valid index never needs more) and the file data none: a well-compressing file has far more data
                # nodes than one per 256 bytes, and running out there turned its blocks into holes
                ufile.set_seek_budget(image_size // UBIFS_MIN_NODE_BYTES + UBIFS_SEEK_FLOOR,
                                      "UBIFS index walk visits more nodes than the image holds (cyclic index)")
                walk.index(uf, uf.master_node.root_lnum, uf.master_node.root_offs, inodes, [])
                ufile.set_seek_budget(None)
                if 1 not in inodes:
                    raise NotThisFormat("no UBIFS root inode")
                self._emit(uf, inodes, ctx)
        except NotThisFormat:
            raise
        except LimitExceeded:
            raise
        except (Exception, SystemExit) as e:  # noqa: BLE001 - ubi_reader aborts on fatal errors
            if not ctx.entries:
                raise NotThisFormat(f"ubifs: {type(e).__name__}: {e}")
            ctx.warn(f"ubifs: stopped early: {type(e).__name__}: {e}")
        finally:
            if ufile is not None:
                ufile.close()

    def _emit(self, uf, inodes, ctx: ExtractContext) -> None:
        from ubireader.ubifs.decrypt import decrypt_symlink_target
        from ubireader.ubifs.defines import (UBIFS_ITYPE_BLK, UBIFS_ITYPE_CHR, UBIFS_ITYPE_DIR,
                                              UBIFS_ITYPE_FIFO, UBIFS_ITYPE_LNK, UBIFS_ITYPE_REG,
                                              UBIFS_ITYPE_SOCK)

        stack: list[tuple[int, str, int]] = [(1, "", 0)]
        seen: set[int] = set()
        count = 0
        while stack:
            ctx.check()
            dino, prefix, depth = stack.pop()
            if dino in seen:
                continue
            seen.add(dino)
            if depth > MAX_DEPTH:
                ctx.warn("ubifs: directory depth limit")
                continue
            for dent in inodes.get(dino, {}).get("dent", []) or []:
                count += 1
                if count > MAX_ITEMS:
                    ctx.warn("ubifs: entry limit reached")
                    return
                ctx.check()
                dname = dent.name
                if isinstance(dname, (bytes, bytearray)):
                    dname = bytes(dname).decode("utf-8", "surrogateescape")
                dname = str(dname).replace("\x00", "")
                if not dname or dname in (".", "..") or "/" in dname:
                    continue
                rel = f"{prefix}/{dname}" if prefix else dname
                inode = inodes.get(dent.inum)
                if inode is None:
                    ctx.warn(f"ubifs: missing inode for {rel}")
                    continue
                ino = inode.get("ino")
                mode = int(getattr(ino, "mode", 0) or 0) or None
                try:
                    if dent.type == UBIFS_ITYPE_DIR:
                        ctx.add_dir(rel, mode=mode)
                        stack.append((dent.inum, rel, depth + 1))
                    elif dent.type == UBIFS_ITYPE_REG:
                        size = int(getattr(ino, "size", 0) or 0)
                        if size > ctx.limits.max_file_bytes:
                            ctx.warn(f"ubifs: {rel} exceeds the file size limit")
                            continue
                        tmp = ctx.tempdir() / "file.bin"
                        with _quiet():
                            _ubifs_write_file(uf, inode, inodes, rel, tmp, ctx)
                        ctx.add_file(rel, tmp, mode=mode)
                    elif dent.type == UBIFS_ITYPE_LNK:
                        with _quiet():
                            target = decrypt_symlink_target(uf, inodes, dent)
                        ctx.add_symlink(rel, str(target), mode=mode)
                    elif dent.type in (UBIFS_ITYPE_BLK, UBIFS_ITYPE_CHR):
                        ctx.add_other(rel, "device", mode=mode)
                    elif dent.type == UBIFS_ITYPE_FIFO:
                        ctx.add_other(rel, "fifo", mode=mode)
                    elif dent.type == UBIFS_ITYPE_SOCK:
                        ctx.add_other(rel, "socket", mode=mode)
                except LimitExceeded:
                    raise
                except (Exception, SystemExit) as e:  # noqa: BLE001
                    ctx.warn(f"ubifs: {rel}: {type(e).__name__}: {e}")


# ================================================================================ FAT
FAT_EOC = {"FAT12": 0xFF8, "FAT16": 0xFFF8, "FAT32": 0x0FFFFFF8}
FAT_BAD = {"FAT12": 0xFF7, "FAT16": 0xFFF7, "FAT32": 0x0FFFFFF7}


def _fat_bpb(buf: bytes) -> dict[str, Any] | None:
    """Validate a FAT boot sector and derive the volume geometry (Microsoft cluster-count rule)."""
    if len(buf) < 512 or buf[510:512] != b"\x55\xaa":
        return None
    bps = struct.unpack_from("<H", buf, 11)[0]
    spc = buf[13]
    reserved = struct.unpack_from("<H", buf, 14)[0]
    nfats = buf[16]
    root_ent = struct.unpack_from("<H", buf, 17)[0]
    tot16 = struct.unpack_from("<H", buf, 19)[0]
    media = buf[21]
    fat16 = struct.unpack_from("<H", buf, 22)[0]
    tot32 = struct.unpack_from("<I", buf, 32)[0]
    fat32 = struct.unpack_from("<I", buf, 36)[0]
    if bps not in (512, 1024, 2048, 4096) or spc == 0 or spc & (spc - 1) or spc > 128:
        return None
    if reserved == 0 or not 1 <= nfats <= 4:
        return None
    if not (media == 0xF0 or media >= 0xF8):
        return None
    fat_size = fat16 if fat16 else fat32
    if fat_size == 0:
        return None
    if fat16 == 0 and root_ent != 0:
        return None
    total = tot16 if tot16 else tot32
    if total == 0:
        return None
    root_dir_sectors = (root_ent * 32 + bps - 1) // bps
    meta_sectors = reserved + nfats * fat_size + root_dir_sectors
    if meta_sectors >= total:
        return None
    clusters = (total - meta_sectors) // spc
    if clusters < 1:
        return None
    if clusters < 4085:
        kind = "FAT12"
    elif clusters < 65525:
        kind = "FAT16"
    else:
        kind = "FAT32"
    if (kind == "FAT32") != (fat16 == 0):
        return None
    if kind != "FAT32" and buf[54:57] != b"FAT":
        return None
    root_cluster = struct.unpack_from("<I", buf, 44)[0] if kind == "FAT32" else 0
    return {
        "bps": bps, "spc": spc, "reserved": reserved, "nfats": nfats, "root_ent": root_ent,
        "fat_size": fat_size, "total": total, "root_dir_sectors": root_dir_sectors,
        "meta_sectors": meta_sectors, "clusters": clusters, "kind": kind, "root_cluster": root_cluster, "media": media,
        "label": buf[54:62].decode("ascii", "replace").strip() if kind != "FAT32" else buf[82:90].decode("ascii", "replace").strip(),
    }


def _lfn_checksum(short: bytes) -> int:
    s = 0
    for c in short:
        s = (((s & 1) << 7) + (s >> 1) + c) & 0xFF
    return s


class _FatVolume:
    def __init__(self, f: BinaryIO, base: int, end: int, bpb: dict[str, Any], ctx: ExtractContext):
        self.f = f
        self.base = base
        self.end = end
        self.bpb = bpb
        self.ctx = ctx
        self.kind = bpb["kind"]
        self.csize = bpb["spc"] * bpb["bps"]
        self.data_base = base + bpb["meta_sectors"] * bpb["bps"]
        self.fat, note = fs3_fat.pick_fat(f, base, end, bpb, bpb["media"])
        if note:
            ctx.warn(note)

    def next_cluster(self, n: int) -> int | None:
        fat = self.fat
        if self.kind == "FAT12":
            off = n + (n >> 1)
            if off + 2 > len(fat):
                return None
            v = fat[off] | (fat[off + 1] << 8)
            return (v >> 4) if n & 1 else (v & 0xFFF)
        if self.kind == "FAT16":
            off = 2 * n
            if off + 2 > len(fat):
                return None
            return struct.unpack_from("<H", fat, off)[0]
        off = 4 * n
        if off + 4 > len(fat):
            return None
        return struct.unpack_from("<I", fat, off)[0] & 0x0FFFFFFF

    def chain(self, start: int) -> Iterator[int]:
        """Cluster numbers of a chain, stopping at end-of-chain, bad clusters, out-of-range values and loops."""
        seen: set[int] = set()
        n = start
        limit = self.bpb["clusters"] + 2
        while True:
            if n < 2 or n >= limit or n in seen:
                return
            seen.add(n)
            yield n
            nxt = self.next_cluster(n)
            if nxt is None or nxt >= FAT_EOC[self.kind] or nxt == FAT_BAD[self.kind] or nxt == 0:
                return
            n = nxt

    def read_cluster(self, n: int) -> bytes:
        pos = self.data_base + (n - 2) * self.csize
        if pos >= self.end:
            return b""
        self.f.seek(pos)
        return self.f.read(min(self.csize, self.end - pos))

    def read_chain(self, start: int, limit: int) -> bytes:
        out = bytearray()
        for n in self.chain(start):
            self.ctx.check()
            out += self.read_cluster(n)
            if len(out) >= limit:
                break
        return bytes(out[:limit])

    def root_entries(self) -> bytes:
        if self.kind == "FAT32":
            return self.read_chain(self.bpb["root_cluster"], MAX_DIR_BYTES)
        root_off = self.base + (self.bpb["reserved"] + self.bpb["nfats"] * self.bpb["fat_size"]) * self.bpb["bps"]
        n = min(self.bpb["root_dir_sectors"] * self.bpb["bps"], MAX_DIR_BYTES)
        if root_off >= self.end:
            return b""
        self.f.seek(root_off)
        return self.f.read(min(n, self.end - root_off))

    def is_empty(self, root: bytes) -> bool:
        """A freshly formatted volume: the root directory lists nothing (a volume label at most), and the allocation
        table has no cluster in use (FAT32's root directory cluster aside). A volume whose directory was wiped but whose
        table still has chains is not empty: its files are somewhere, and the caller reports it as unread."""
        if len(root) < 32 or self.parse_dir(root):
            return False
        for i in range(0, min(len(root) - 31, 1 << 16), 32):
            if root[i] == 0x00:
                break
            if root[i] != 0xE5 and not root[i + 11] & 0x08:  # not a deleted entry, not the label
                return False
        used_from = {"FAT12": 3, "FAT16": 4, "FAT32": 12}[self.kind]
        n = self.bpb["clusters"] + 2
        span = {"FAT12": (n * 3 + 1) // 2, "FAT16": n * 2, "FAT32": n * 4}[self.kind]
        tail = self.fat[used_from:span]
        return tail.count(0) == len(tail)

    def parse_dir(self, data: bytes) -> list[tuple[str, int, int, int]]:
        """Return (name, attr, first_cluster, size) for live entries; LFN names are used when their checksum matches."""
        out: list[tuple[str, int, int, int]] = []
        lfn: dict[int, bytes] = {}
        lfn_sum: int | None = None
        for i in range(0, len(data) - 31, 32):
            ent = data[i:i + 32]
            if ent[0] == 0x00:
                break
            if ent[0] == 0xE5:
                lfn, lfn_sum = {}, None
                continue
            attr = ent[11]
            if attr == 0x0F:
                seq = ent[0]
                order = seq & 0x1F
                if seq & 0x40:
                    lfn, lfn_sum = {}, ent[13]
                if lfn_sum is None or ent[13] != lfn_sum or not 1 <= order <= 20:
                    lfn, lfn_sum = {}, None
                    continue
                lfn[order] = ent[1:11] + ent[14:26] + ent[28:32]
                continue
            if attr & 0x08 and not attr & 0x10:  # volume label
                lfn, lfn_sum = {}, None
                continue
            short = ent[0:11]
            name = None
            if lfn and lfn_sum is not None and _lfn_checksum(short) == lfn_sum and sorted(lfn) == list(range(1, len(lfn) + 1)):
                raw = b"".join(lfn[k] for k in sorted(lfn))
                name = raw.decode("utf-16-le", "replace").split("\x00")[0].split("￿")[0]
            lfn, lfn_sum = {}, None
            if not name:
                base = short[0:8].rstrip(b" ")
                ext = short[8:11].rstrip(b" ")
                if base[:1] == b"\x05":
                    base = b"\xe5" + base[1:]
                base_s = base.decode("cp437", "replace")
                ext_s = ext.decode("cp437", "replace")
                if ent[12] & 0x08:
                    base_s = base_s.lower()
                if ent[12] & 0x10:
                    ext_s = ext_s.lower()
                name = base_s + ("." + ext_s if ext_s else "")
            if name in (".", "..") or not name:
                continue
            first = (struct.unpack_from("<H", ent, 20)[0] << 16) | struct.unpack_from("<H", ent, 26)[0]
            size = struct.unpack_from("<I", ent, 28)[0]
            out.append((name, attr, first, size))
            if len(out) > MAX_ITEMS:
                break
        return out


class Fat(Handler):
    name = "fat"
    fmt = "fat"
    magics = [(54, b"FAT12"), (54, b"FAT16"), (54, b"FAT1"), (82, b"FAT32")]
    is_filesystem = True
    isolate = False
    priority = 50

    def probe(self, f, offset, size):
        bpb, _note = fs3_fat.boot_bpb(f, offset, _fat_bpb)
        if bpb is None:
            return None
        length = min(bpb["total"] * bpb["bps"], size - offset)
        return self.match(offset, length, kind=bpb["kind"])

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            bpb, note = fs3_fat.boot_bpb(f, offset, _fat_bpb)
            if bpb is None:
                raise NotThisFormat("bad FAT boot sector")
            if note:
                ctx.warn(note)
            vol = _FatVolume(f, offset, end, bpb, ctx)
            ctx.meta.update({"fat_type": bpb["kind"], "volume_label": bpb["label"],
                             "clusters": bpb["clusters"], "cluster_size": vol.csize})
            root = vol.root_entries()
            if vol.is_empty(root):
                ctx.meta["empty_volume"] = True  # a formatted volume with nothing on it: opened, not unreadable
                return
            stack: list[tuple[str, bytes | int, int, set[int]]] = [("", root, 0, set())]
            count = 0
            while stack:
                ctx.check()
                prefix, data, depth, seen = stack.pop()
                if isinstance(data, int):
                    data = vol.read_chain(data, MAX_DIR_BYTES)
                if depth > MAX_DEPTH:
                    ctx.warn("fat: directory depth limit")
                    continue
                for name, attr, first, size in vol.parse_dir(data):
                    count += 1
                    if count > MAX_ITEMS:
                        ctx.warn("fat: entry limit reached")
                        return
                    ctx.check()
                    rel = f"{prefix}/{name}" if prefix else name
                    if "/" in name or "\\" in name:
                        continue
                    if attr & 0x10:
                        ctx.add_dir(rel)
                        if first < 2 or first in seen:
                            continue
                        stack.append((rel, first, depth + 1, seen | {first}))
                        continue
                    if size > ctx.limits.max_file_bytes:
                        ctx.warn(f"fat: {rel} exceeds the file size limit")
                        continue
                    if size == 0 or first < 2:
                        ctx.add_file(rel, b"")
                        continue
                    tmp = ctx.tempdir() / "file.bin"
                    with open(tmp, "wb") as out:
                        written = 0
                        for n in vol.chain(first):
                            ctx.check()
                            chunk = vol.read_cluster(n)
                            take = min(len(chunk), size - written)
                            out.write(chunk[:take])
                            written += take
                            if written >= size:
                                break
                    if written < size:
                        ctx.warn(f"fat: {rel} truncated ({written} of {size} bytes)")
                    ctx.add_file(rel, tmp)


# ================================================================================ ISO9660
class Iso9660(Handler):
    name = "iso9660"
    fmt = "iso9660"
    magics = [(0x8001, b"CD001")]
    is_filesystem = True
    isolate = True
    priority = 60

    def probe(self, f, offset, size):
        pvd = read_at(f, offset + 0x8000, 2048)
        if len(pvd) < 2048 or pvd[0] != 1 or pvd[1:6] != b"CD001" or pvd[6] != 1:
            return None
        blocks = struct.unpack_from("<I", pvd, 80)[0]
        if struct.unpack_from(">I", pvd, 84)[0] != blocks or blocks == 0:
            return None
        length = blocks * 2048
        if offset + length > size:
            length = None
        return self.match(offset, length, blocks=blocks)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        import pycdlib

        with open(src, "rb") as f:
            win = io.BufferedReader(Window(f, offset, length), 1 << 16)
            iso = pycdlib.PyCdlib()
            try:
                iso.open_fp(win)
            except Exception as e:  # noqa: BLE001 - pycdlib raises its own error types
                raise NotThisFormat(f"pycdlib: {type(e).__name__}: {e}")
            try:
                self._emit(iso, ctx)
            finally:
                with contextlib.suppress(Exception):
                    iso.close()

    def _emit(self, iso, ctx: ExtractContext) -> None:
        import pycdlib  # noqa: F401 - keeps the module imported for the get_* calls below

        if iso.has_rock_ridge():
            ns, kw = "rock ridge", "rr_path"
        elif iso.has_joliet():
            ns, kw = "joliet", "joliet_path"
        else:
            ns, kw = "iso9660", "iso_path"
        ctx.meta["iso_namespace"] = ns
        stack: list[tuple[str, int]] = [("/", 0)]
        seen: set[str] = set()
        count = 0
        while stack:
            ctx.check()
            path, depth = stack.pop()
            if path in seen or depth > MAX_DEPTH:
                continue
            seen.add(path)
            try:
                children = list(iso.list_children(**{kw: path}))
            except Exception as e:  # noqa: BLE001
                ctx.warn(f"iso: cannot list {path}: {type(e).__name__}")
                continue
            for child in children:
                count += 1
                if count > MAX_ITEMS:
                    ctx.warn("iso: entry limit reached")
                    return
                ctx.check()
                query, name = _iso_name(child, kw)
                if name in ("", ".", "..") or "/" in name or "/" in query:
                    continue
                full = path.rstrip("/") + "/" + query
                rel = (path.rstrip("/") + "/" + name).lstrip("/")
                try:
                    if child.is_dir():
                        ctx.add_dir(rel)
                        stack.append((full, depth + 1))
                        continue
                    if _iso_is_symlink(child):
                        ctx.add_symlink(rel, _iso_symlink_target(child))
                        continue
                    if child.get_data_length() > ctx.limits.max_file_bytes:
                        ctx.warn(f"iso: {rel} exceeds the file size limit")
                        continue
                    tmp = ctx.tempdir() / "file.bin"
                    with open(tmp, "wb") as out:
                        iso.get_file_from_iso_fp(out, **{kw: full})
                    ctx.add_file(rel, tmp)
                except LimitExceeded:
                    raise
                except Exception as e:  # noqa: BLE001 - one bad record never stops the tree
                    ctx.warn(f"iso: {rel}: {type(e).__name__}: {e}")


def _iso_name(child, kw: str) -> tuple[str, str]:
    """(path component to query pycdlib with, display name)."""
    if kw == "rr_path" and child.rock_ridge is not None:
        n = child.rock_ridge.name().decode("utf-8", "replace")
        return n, n
    if kw == "joliet_path":
        n = child.file_identifier().decode("utf-16-be", "replace")
        return n, n
    raw = child.file_identifier().decode("utf-8", "replace")
    return raw, raw.split(";")[0]


def _iso_is_symlink(child) -> bool:
    rr = getattr(child, "rock_ridge", None)
    try:
        return bool(rr is not None and rr.is_symlink())
    except Exception:  # noqa: BLE001 - not every record carries a usable RR entry
        return False


def _iso_symlink_target(child) -> str:
    return child.rock_ridge.symlink_path().decode("utf-8", "replace")


# ================================================================================ yaffs2
YAFFS_LE = b"\x03\x00\x00\x00\x01\x00\x00\x00\xff\xff"
YAFFS_BE = b"\x00\x00\x00\x03\x00\x00\x00\x01\xff\xff"
# the first object of an image built by mkyaffs2image may be a file or a symlink in the root directory
_Y_FIRST = [YAFFS_LE, YAFFS_BE, b"\x01\x00\x00\x00\x01\x00\x00\x00\xff\xff", b"\x00\x00\x00\x01\x00\x00\x00\x01\xff\xff",
            b"\x02\x00\x00\x00\x01\x00\x00\x00\xff\xff", b"\x00\x00\x00\x02\x00\x00\x00\x01\xff\xff"]
_Y_TYPES = {1: "file", 2: "symlink", 3: "dir", 4: "hardlink", 5: "special"}
_Y_LAYOUTS = [(2048, 64), (4096, 128), (512, 16)] + [(p, s) for p in (2048, 4096, 8192, 16384) for s in (16, 32, 64, 128, 256, 512)
                                                      if (p, s) not in ((2048, 64), (4096, 128))]  # NAND geometries seen in vendor dumps
_Y_TAG_OFFSETS = (0, 2)  # tags at the start of the spare area (mkyaffs2image) or after the bad-block marker (nanddump)
# struct yaffs_obj_hdr: type u32 @0, parent u32 @4, checksum u16 @8, name[256] @10, (2 bytes padding),
# yst_mode u32 @268, uid @272, gid @276, atime @280, mtime @284, ctime @288, file_size_low @292, equiv_id @296,
# alias[160] @300
_Y_MODE, _Y_SIZE, _Y_EQUIV, _Y_ALIAS, _Y_END = 268, 292, 296, 300, 460
_Y_EXTRA_HEADER = 0x80000000  # packed tags2: a header chunk's chunk_id carries this flag and the parent id
_Y_OBJ_MASK = 0x0FFFFFFF  # ... and its obj_id carries the object type in the top bits


def _y_header(buf: bytes, e: str) -> dict[str, Any] | None:
    """Parse the leading object header of a yaffs2 chunk (type, parent, name, mode, size, alias)."""
    if len(buf) < _Y_END:
        return None
    otype, parent, chk = struct.unpack_from(e + "IIH", buf, 0)
    if otype not in _Y_TYPES or chk != 0xFFFF or not 0 <= parent < (1 << 20):
        return None
    raw = buf[10:266]
    nul = raw.find(b"\x00")
    name = raw if nul < 0 else raw[:nul]
    if len(name) > 255:
        return None
    mode, = struct.unpack_from(e + "I", buf, _Y_MODE)
    size = struct.unpack_from(e + "I", buf, _Y_SIZE)[0]
    equiv = struct.unpack_from(e + "I", buf, _Y_EQUIV)[0]
    alias_raw = buf[_Y_ALIAS:_Y_END]
    anul = alias_raw.find(b"\x00")
    alias = alias_raw if anul < 0 else alias_raw[:anul]
    return {"type": _Y_TYPES[otype], "parent": parent, "name": name, "mode": mode, "size": size,
            "alias": alias, "equiv": equiv}


def _y_tags(tags: bytes, e: str) -> tuple[int, int, int, int, bool]:
    """(seq, obj_id, chunk_id, n_bytes, is_header) from packed tags2, with or without extra header info."""
    seq, obj_id, chunk_id, n_bytes = struct.unpack_from(e + "IIII", tags, 0)
    if chunk_id & _Y_EXTRA_HEADER:
        return seq, obj_id & _Y_OBJ_MASK, 0, n_bytes, True
    return seq, obj_id, chunk_id, n_bytes, chunk_id == 0


def _y_spare(raw: bytes, toff: int) -> bytes:
    """A 16-byte spare area behind a 2-byte bad-block marker holds only the first 14 bytes of the 16-byte tags; the
    two missing bytes are the top half of n_bytes, which is 0 for any chunk of at most 64 KiB."""
    if len(raw) == toff + 14:
        return raw + bytes(2)
    return raw


def _y_layout(f: BinaryIO, offset: int, end: int) -> tuple[int, int, str, int] | None:
    """Pick (page, spare, endian, tag offset): the layout whose first 16 chunk strides start with the most valid
    object headers.

    An object header of the root directory must sit at ``offset``; at least two valid headers must be found.
    Ties keep the first candidate, so the larger page size wins over the 512-byte layout, and tags at the
    start of the spare area win over tags after the bad-block marker.
    """
    f.seek(offset)
    first = f.read(10)
    if first not in _Y_FIRST:
        return None
    e0 = "<" if first[0] else ">"
    best: tuple[int, int, str, int] | None = None
    best_hits = 1
    for page, spare in _Y_LAYOUTS:
        stride = page + spare
        for toff in _Y_TAG_OFFSETS:
            hits = 0
            for i in range(0, 16):
                pos = offset + i * stride
                if pos + page > end:
                    break
                f.seek(pos)
                pg = f.read(page)
                spare_b = _y_spare(f.read(spare), toff)
                if len(spare_b) < toff + 16 or _y_header(pg, e0) is None:
                    continue
                _seq, obj_id, _cid, _n, is_header = _y_tags(spare_b[toff:toff + 16], e0)
                if is_header and 0 < obj_id < (1 << 20):
                    hits += 1
            if hits > best_hits:
                best, best_hits = (page, spare, e0, toff), hits
    return best


class Yaffs2(Handler):
    """Best-effort yaffs2 reader (see docs/limits in the report). Not carvable."""

    name = "yaffs2"
    fmt = "yaffs2"
    magics = [(0, m) for m in _Y_FIRST]
    is_filesystem = True
    isolate = False
    carvable = False
    priority = 40

    def probe(self, f, offset, size):
        if _y_layout(f, offset, size) is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            fsize = f.tell()
            end = fsize if length is None else min(fsize, offset + length)
            layout = _y_layout(f, offset, end)
            if layout is None:
                raise NotThisFormat("no yaffs2 object headers")
            page, spare, e, toff = layout
            stride = page + spare
            ctx.meta.update({"page_size": page, "spare_size": spare, "endian": "little" if e == "<" else "big",
                             "tag_offset": toff})
            objs: dict[int, dict[str, Any]] = {}
            # Object header: chunk_id 0 in the spare tags; data chunks carry (obj_id, chunk_id, n_bytes).
            datas: dict[int, dict[int, tuple[int, int, bytes]]] = {}
            n_chunks = (end - offset) // stride
            for i in range(n_chunks):
                ctx.check()
                pos = offset + i * stride
                f.seek(pos)
                chunk = f.read(page)
                spare_b = _y_spare(f.read(spare), toff)
                if len(spare_b) < toff + 16:
                    break
                seq, obj_id, chunk_id, n_bytes, is_header = _y_tags(spare_b[toff:toff + 16], e)
                if obj_id == 0 or obj_id >= (1 << 20):
                    continue
                if is_header:
                    hdr = _y_header(chunk, e)
                    if hdr is None:
                        continue
                    cur = objs.get(obj_id)
                    if cur is None or seq >= cur["_seq"]:
                        hdr["_seq"] = seq
                        objs[obj_id] = hdr
                elif chunk_id < (1 << 20) and n_bytes <= page:
                    slot = datas.setdefault(obj_id, {})
                    cur = slot.get(chunk_id)
                    if cur is None or seq >= cur[0]:
                        slot[chunk_id] = (seq, n_bytes, chunk[:n_bytes])
                if len(objs) > MAX_ITEMS:
                    ctx.warn("yaffs2: object limit reached")
                    break
            if not objs:
                raise NotThisFormat("no yaffs2 objects")
            children: dict[int, list[int]] = {}
            for oid, hdr in objs.items():
                if oid == 1:
                    continue
                children.setdefault(hdr["parent"], []).append(oid)
            stack: list[tuple[int, str, int]] = [(1, "", 0)]
            seen: set[int] = set()
            while stack:
                ctx.check()
                dino, prefix, depth = stack.pop()
                if dino in seen or depth > MAX_DEPTH:
                    continue
                seen.add(dino)
                for oid in children.get(dino, []):
                    hdr = objs[oid]
                    name = hdr["name"].decode("utf-8", "surrogateescape")
                    if not name or "/" in name or name in (".", ".."):
                        continue
                    rel = f"{prefix}/{name}" if prefix else name
                    try:
                        if hdr["type"] == "dir":
                            ctx.add_dir(rel, mode=hdr["mode"] or None)
                            stack.append((oid, rel, depth + 1))
                        elif hdr["type"] == "symlink":
                            ctx.add_symlink(rel, hdr["alias"].decode("utf-8", "surrogateescape"))
                        elif hdr["type"] == "file":
                            self._write_file(ctx, rel, hdr, datas.get(oid, {}), page)
                        elif hdr["type"] == "hardlink" and objs.get(hdr["equiv"], {}).get("type") == "file":
                            # another name of a file: its content is the equivalent object's
                            target = objs[hdr["equiv"]]
                            self._write_file(ctx, rel, target, datas.get(hdr["equiv"], {}), page)
                        else:
                            ctx.add_other(rel, "special" if hdr["type"] == "special" else hdr["type"])
                    except LimitExceeded:
                        raise
                    except Exception as ex:  # noqa: BLE001
                        ctx.warn(f"yaffs2: {rel}: {type(ex).__name__}: {ex}")

    def _write_file(self, ctx, rel, hdr, chunks, page):
        size = hdr["size"]
        if size > ctx.limits.max_file_bytes:
            ctx.warn(f"yaffs2: {rel} exceeds the file size limit")
            return
        if size == 0:
            ctx.add_file(rel, b"", mode=hdr["mode"] or None)
            return
        ctx.budget.check("output", size)  # a header's size claim is charged before a byte is written (hole fill)
        tmp = ctx.tempdir() / "file.bin"
        with open(tmp, "wb") as out:
            for cid in sorted(chunks):
                if (cid - 1) * page >= size:
                    break
                _seq, n_bytes, data = chunks[cid]
                out.seek((cid - 1) * page)
                out.write(data[: min(n_bytes, size - (cid - 1) * page)])
            out.truncate(size)
        ctx.add_file(rel, tmp, mode=hdr["mode"] or None)


HANDLERS = [Jffs2, Ubi, Ubifs, Fat, Iso9660, Yaffs2]
