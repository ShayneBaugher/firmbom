"""Single-stream compression formats: gzip, zlib, bzip2, xz, lzma-alone, zstd, lz4, lzop."""

from __future__ import annotations

import bz2
import io
import itertools
import lzma
import os
import re
import struct
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Callable

from ..base import ExtractContext, Handler, Match, NotThisFormat, Window, read_at

PROBE_IN = 1 << 16
PROBE_OUT = 1 << 20  # a probe decodes at most this much: enough to judge, never a decompression bomb
OUT_STEP = 1 << 20  # one decode call yields at most this much; the rest waits in the decoder
LZMA_MEMLIMIT = 256 << 20  # the header of an .xz/.lzma stream chooses the dictionary: never allocate more than this
ZSTD_MAX_WINDOW = 1 << 27  # zstd's own default limit (128 MiB)
LZOP_MAX_BLOCK = 64 << 20  # lzop's largest uncompressed block (its -b option stops at 64 MiB)


def _xz() -> Any:
    return lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=LZMA_MEMLIMIT)


def _lzma_alone() -> Any:
    return lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=LZMA_MEMLIMIT)


def _bounded(d: Any, data: bytes, limit: int) -> tuple[bytes, bytes, bool]:
    """Decode ``data`` yielding at most ``limit`` bytes: (output, input not yet taken, decoder holds more output).

    zlib keeps the input it did not take in ``unconsumed_tail``; lzma and bz2 keep pending output inside the
    decoder (``needs_input`` false). Decoders without a bound (none in use here) decode everything."""
    if hasattr(d, "unconsumed_tail"):
        out = d.decompress(data, limit)
        return out, d.unconsumed_tail, False
    if hasattr(d, "needs_input"):
        out = d.decompress(data, limit)
        return out, b"", not d.needs_input and not d.eof
    return d.decompress(data), b"", False


class _Stream(io.RawIOBase):
    """Turns (raw reader, decompressor) into a readable stream; tracks consumed input.

    Each decode call yields at most OUT_STEP bytes, so memory stays bounded whatever the compression ratio
    (a 510 KB gzip bomb once inflated 512 MiB in two calls)."""

    def __init__(self, raw: BinaryIO, make: Callable[[], Any], multi: bool | bytes = False,
                 unused_attr: str = "unused_data"):
        self.raw = raw
        self.make = make
        self.d = make()
        self.multi = bool(multi)
        self.multi_magic = multi if isinstance(multi, bytes) else b"\x1f\x8b\x08"  # what the next member starts with
        self.buf = b""
        self.eof = False
        self.consumed = 0
        self.unused_attr = unused_attr
        self.members = 1
        self.pending = b""  # input the decoder has not taken yet (zlib)
        self.more = False  # the decoder holds output not yet returned (lzma, bz2)
        self.check_failed: str | None = None  # the trailer's checksum or length did not match (zlib, gzip)

    def readable(self) -> bool:
        return True

    @staticmethod
    def _replay(d: Any, chunk: bytes, piece: int = 4096) -> bytes:
        """What ``d`` (a zlib decoder) yields from ``chunk`` fed ``piece`` bytes at a time, up to the piece whose
        trailer check fails."""
        out = bytearray()
        try:
            for i in range(0, len(chunk), piece):
                data = chunk[i:i + piece]
                while data:
                    got = d.decompress(data, OUT_STEP)
                    out += got
                    data = d.unconsumed_tail
                    if len(out) > 64 * OUT_STEP:
                        return bytes(out)
        except zlib.error:
            pass
        return bytes(out)

    def _eof_of(self, d: Any) -> bool:
        return bool(getattr(d, "eof", False))

    def _next_member(self, unused: bytes) -> bytes | None:
        """The bytes of the next member (leading zero padding dropped) when ``unused`` and the input after it start one,
        else None. The member may begin exactly at the end of the chunk, so more input is read when the rest is too
        short to tell."""
        magic = self.multi_magic
        rest = unused.lstrip(b"\x00")
        extra = 0
        while len(rest) < len(magic):
            more = self.raw.read(1 << 18)
            if not more:
                return None
            extra += len(more)
            rest = (rest + more).lstrip(b"\x00")
        if rest[:len(magic)] != magic:
            return None
        self.consumed += extra
        return rest

    def readinto(self, b) -> int:  # type: ignore[override]
        while not self.buf and not self.eof:
            if self.pending or self.more:
                chunk, self.pending = self.pending, b""
            else:
                chunk = self.raw.read(1 << 18)
                if not chunk:
                    self.eof = True
                    try:
                        tail = self.d.flush(OUT_STEP) if hasattr(self.d, "unconsumed_tail") else (
                            self.d.flush() if hasattr(self.d, "flush") else b"")
                    except Exception:  # noqa: BLE001
                        tail = b""
                    self.buf += tail
                    break
                self.consumed += len(chunk)
            backup = self.d.copy() if hasattr(self.d, "unconsumed_tail") and not self.pending else None
            try:
                out, self.pending, self.more = _bounded(self.d, chunk, OUT_STEP)
            except EOFError:
                out, self.pending, self.more = b"", b"", False
            except zlib.error as e:
                if not _TRAILER_CHECK.search(str(e)):
                    raise
                # the stream decoded to its end and only its trailer's checksum or length disagrees (a damaged
                # image: UniFi Protect cv22's rootfs): what was decoded is kept, marked as damaged, instead of the
                # whole stream being thrown away. The failed call is replayed in small pieces from a copy of the
                # decoder taken before it, so only the output of the last piece is lost
                self.check_failed = str(e)
                out = self._replay(backup, chunk) if backup is not None else b""
                self.pending, self.more = b"", False
                self.eof = True
            self.buf += out
            if self._eof_of(self.d):
                unused = getattr(self.d, self.unused_attr, b"") or b""
                self.consumed -= len(unused)
                # concatenated members (gzip, xz streams, bzip2 streams), possibly separated by zero padding: the next
                # one is decoded on the next turn from what this chunk left over (any number of them, one per turn)
                nxt = self._next_member(unused) if self.multi else None
                if nxt is not None:
                    self.d = self.make()
                    self.members += 1
                    self.consumed += len(unused)
                    # the next member starts in the rest of this chunk: decoded on the next turn, bounded
                    self.pending, self.more = nxt, False
                else:
                    self.eof = True
        n = min(len(b), len(self.buf))
        b[:n] = self.buf[:n]
        self.buf = self.buf[n:]
        return n


def _out_name(m: Match, exts: tuple[str, ...], default_suffix: str = "") -> str:
    name = m.info.get("inner_name") or m.info.get("src_name") or "data"
    name = name.split("/")[-1]
    low = name.lower()
    for e in exts:
        if low.endswith(e):
            base = name[: -len(e)]
            if e in (".tgz", ".taz"):
                return base + ".tar"
            return base or "decompressed"
    if name.startswith("@0x"):
        return "decompressed" + default_suffix
    return name + ".out"


def _probe_decompress(f: BinaryIO, offset: int, make: Callable[[], Any], need: int = 64) -> bytes | None:
    data = read_at(f, offset, PROBE_IN)
    try:
        d = make()
        out, _rest, _more = _bounded(d, data, max(need, PROBE_OUT))
    except Exception:  # noqa: BLE001 - includes LZMA's memory-limit error for a hostile dictionary size
        return None
    if len(out) >= need or getattr(d, "eof", False):
        return out
    return None


MEASURE_MAX_OUT = 256 << 20  # longer streams fall back to "ends at the next magic"
_TRAILER_CHECK = re.compile(r"incorrect (?:data|length) check")


def _measure(f: BinaryIO, offset: int, size: int, make: Callable[[], Any], multi: bool | bytes = False) -> int | None:
    """Compressed length of the stream at ``offset`` (decoding and discarding the output), or None when
    the stream does not end cleanly within the file. Lets the carver skip magics *inside* the stream
    instead of cutting the stream at them."""
    try:
        s = _Stream(io.BufferedReader(Window(f, offset, size - offset), 1 << 18), make, multi=multi)
        out = 0
        buf = bytearray(1 << 20)
        while out < MEASURE_MAX_OUT:
            n = s.readinto(buf)
            if not n:
                break
            out += n
    except Exception:  # noqa: BLE001
        return None
    return s.consumed if s.eof and s.consumed > 0 and _ended(s) else None


def _ended(s: "_Stream") -> bool:
    return bool(getattr(s.d, "eof", False))


def _stream_extract(src: Path, offset: int, length: int | None, ctx: ExtractContext, m: Match,
                    make: Callable[[], Any], exts: tuple[str, ...], multi: bool | bytes = False) -> None:
    with open(src, "rb") as f:
        w = Window(f, offset, length)
        s = _Stream(io.BufferedReader(w, 1 << 18), make, multi=multi)
        ctx.add_file(_out_name(m, exts), io.BufferedReader(s, 1 << 20))
        if s.check_failed:
            ctx.warn(f"damaged stream: {s.check_failed}; the decoded data is kept and may be wrong in places")
            ctx.meta["damaged_stream"] = s.check_failed
        elif not _ended(s):
            ctx.warn("compressed stream ended before its trailer")
        ctx.consumed = s.consumed if s.eof else None
        if s.eof and s.consumed == 0:
            raise NotThisFormat("empty stream")


class Gzip(Handler):
    uses_source_name = True
    name = "gzip"
    magics = [(0, b"\x1f\x8b\x08")]
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 10)
        if len(hdr) < 10 or hdr[3] & 0xE0:
            return None
        if _probe_decompress(f, offset, lambda: zlib.decompressobj(31), need=16) is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            hdr = read_at(f, offset, 1024)
        if hdr[3] & 0x08:  # FNAME
            p = 10 + (2 + struct.unpack_from("<H", hdr, 10)[0] if hdr[3] & 0x04 else 0)
            end = hdr.find(b"\x00", p)
            if end > p:
                nm = hdr[p:end].decode("latin-1").split("/")[-1]
                if nm and "\\" not in nm:
                    m.info["inner_name"] = nm + ".gz"
        _stream_extract(src, offset, length, ctx, m, lambda: zlib.decompressobj(31),
                        (".tgz", ".gz", ".gzip", ".z", ".cpgz"), multi=True)

    def measure(self, f, offset, size):
        return _measure(f, offset, size, lambda: zlib.decompressobj(31), multi=True)


class Zlib(Handler):
    uses_source_name = True
    name = "zlib"
    magics = [(0, b"\x78\x9c"), (0, b"\x78\xda"), (0, b"\x78\x5e"), (0, b"\x78\x01")]
    priority = 10

    def probe(self, f, offset, size):
        out = _probe_decompress(f, offset, zlib.decompressobj, need=1024)
        if out is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        _stream_extract(src, offset, length, ctx, m, zlib.decompressobj, (".zlib", ".z"))

    def measure(self, f, offset, size):
        return _measure(f, offset, size, zlib.decompressobj)


class Bzip2(Handler):
    uses_source_name = True
    name = "bzip2"
    magics = [(0, b"BZh")]
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 10)
        if len(hdr) < 10 or not (0x31 <= hdr[3] <= 0x39) or hdr[4:10] not in (b"1AY&SY", b"\x17rE8P\x90"):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        _stream_extract(src, offset, length, ctx, m, bz2.BZ2Decompressor, (".tbz2", ".bz2", ".bzip2"), multi=b"BZh")

    def measure(self, f, offset, size):
        return _measure(f, offset, size, bz2.BZ2Decompressor, multi=b"BZh")


class Xz(Handler):
    uses_source_name = True
    name = "xz"
    magics = [(0, b"\xfd7zXZ\x00")]
    priority = 60

    def probe(self, f, offset, size):
        from . import cod_xz

        if cod_xz.needs_own(f, offset):  # a filter liblzma lacks (ARM64): decoded by cod_xz, first piece as the probe
            try:
                next(cod_xz.streams(f, offset, size, {}))
            except Exception:  # noqa: BLE001 - XzError, LZMAError, StopIteration: not a decodable stream
                return None
            return self.match(offset, None, own_filters=True)
        if _probe_decompress(f, offset, _xz, need=1) is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        if m.info.get("own_filters"):
            return self._extract_own(src, offset, length, ctx, m)
        _stream_extract(src, offset, length, ctx, m, _xz, (".txz", ".xz"), multi=b"\xfd7zXZ\x00")

    def _extract_own(self, src, offset, length, ctx, m):
        from . import cod_xz
        from .cod_stream import GenReader

        state = {"end": offset, "why": ""}
        end = os.path.getsize(src) if length is None else offset + length

        def gen(f):
            try:
                yield from cod_xz.streams(f, offset, end, state)
            except (cod_xz.XzError, lzma.LZMAError, EOFError) as e:
                state["why"] = str(e)

        with open(src, "rb") as f:
            ctx.add_file(_out_name(m, (".txz", ".xz")), io.BufferedReader(GenReader(gen(f)), 1 << 20))
        if state["why"]:
            ctx.warn(f"xz stream damaged: {state['why']}")
        ctx.consumed = state["end"] - offset

    def measure(self, f, offset, size):
        return _measure(f, offset, size, _xz, multi=b"\xfd7zXZ\x00")


class LzmaAlone(Handler):
    uses_source_name = True
    """Legacy .lzma (LZMA-alone) streams, common in kernels and router firmware."""

    name = "lzma"
    # properties byte + a dictionary size: the usual 64 KiB multiples start "00 00", the small ones some SDKs use
    # (16, 32, 48 KiB ...) start "00 40/80/c0 00"; every hit is validated by decoding, so a short magic costs little
    magics = [(0, b"\x5d\x00\x00"), (0, b"\x6d\x00\x00"), (0, b"\x6c\x00\x00"), (0, b"\x5e\x00\x00"),
              (0, b"\x5d\x00\x80\x00"), (0, b"\x5d\x00\x40\x00"), (0, b"\x5d\x00\xc0\x00"),
              (0, b"\x5d\x00\x20\x00"), (0, b"\x5d\x00\x10\x00")]
    priority = 20

    @staticmethod
    def header_ok(hdr: bytes) -> bool:
        """The 13-byte header of a plausible stream: properties, a dictionary of 4 KiB to 1 GiB, an unknown or sane size."""
        if len(hdr) < 13 or hdr[0] >= 225:
            return False
        dict_size = struct.unpack_from("<I", hdr, 1)[0]
        if dict_size < 4096 or dict_size > (1 << 30):
            return False
        usize = struct.unpack_from("<Q", hdr, 5)[0]
        return usize == 0xFFFFFFFFFFFFFFFF or 0 < usize <= (16 << 30)

    # carving asks this before it spends a probe on a hit of the 3-byte magics: zeros, which a model or a table is full
    # of, make hundreds of thousands of hits that this header test rejects (it is the first test of probe())
    carve_prefilter = header_ok

    def probe(self, f, offset, size):
        if not self.header_ok(read_at(f, offset, 13)):
            return None
        out = _probe_decompress(f, offset, _lzma_alone, need=4096)
        if out is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        _stream_extract(src, offset, length, ctx, m, _lzma_alone, (".lzma", ".tlz"))

    def measure(self, f, offset, size):
        return _measure(f, offset, size, _lzma_alone)


class Lz4Legacy(Handler):
    uses_source_name = True
    """LZ4 legacy frame (Linux kernel / initramfs lz4 -l)."""

    name = "lz4-legacy"
    magics = [(0, b"\x02\x21\x4c\x18")]
    priority = 55

    def probe(self, f, offset, size):
        try:
            import lz4.block  # noqa: F401
        except ImportError:
            return None
        hdr = read_at(f, offset, 8)
        if len(hdr) < 8:
            return None
        blk = struct.unpack_from("<I", hdr, 4)[0]
        if blk == 0 or blk > (8 << 20) + 0x10000:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        import lz4.block

        def gen():
            with open(src, "rb") as f:
                f.seek(offset + 4)
                end = offset + length if length else None
                while True:
                    pos = f.tell()
                    if end is not None and pos + 4 > end:
                        return
                    hdr = f.read(4)
                    if len(hdr) < 4:
                        return
                    n = struct.unpack("<I", hdr)[0]
                    if n == 0x184C2102:
                        continue
                    if n == 0 or n > (8 << 20) + 0x10000:
                        ctx.consumed = pos - offset
                        return
                    blk = f.read(n)
                    try:
                        yield lz4.block.decompress(blk, uncompressed_size=8 << 20)
                    except Exception:  # noqa: BLE001
                        ctx.consumed = pos - offset
                        return

        ctx.add_file(_out_name(m, (".lz4",)), _GenReader(gen()))


def _lzop_header(f, offset: int, size: int) -> tuple[int, int]:
    """(flags, offset of the first block) of the lzop file at ``offset``; ValueError when it is not one."""
    try:
        return _lzop_header_fields(f, offset, size)
    except (IndexError, struct.error) as e:  # a header cut short: f.read() returned fewer bytes than asked
        raise ValueError("lzop header truncated") from e


def _lzop_header_fields(f, offset: int, size: int) -> tuple[int, int]:
    f.seek(offset + 9)
    version, _lib = struct.unpack(">HH", f.read(4))
    if not 0x0900 <= version <= 0x1040:
        raise ValueError("lzop version")
    if version >= 0x0940:
        f.read(2)  # version needed to extract
    method = f.read(1)[0]
    if not 1 <= method <= 3:
        raise ValueError("lzop method")
    if version >= 0x0940:
        f.read(1)  # level
    flags = struct.unpack(">I", f.read(4))[0]
    if flags & 0x800:  # F_H_FILTER
        f.read(4)
    f.read(4)  # mode
    f.read(4)  # mtime low
    if version >= 0x0940:
        f.read(4)  # mtime high
    nlen = f.read(1)[0]
    f.read(nlen)
    f.read(4)  # header checksum
    if flags & 0x40:  # F_H_EXTRA_FIELD
        xl = struct.unpack(">I", f.read(4))[0]
        if xl > 1 << 20:
            raise ValueError("lzop extra field")
        f.read(xl + 4)
    pos = f.tell()
    if pos + 8 > size:
        raise ValueError("lzop truncated")
    ulen, clen = struct.unpack(">II", f.read(8))
    if ulen == 0 or ulen > (64 << 20) or clen > ulen + (ulen >> 4) + 1024:
        raise ValueError("lzop first block")
    return flags, pos
LZOP_F_H_EXTRA_FIELD = 0x40  # lzop conf.h: an extra field (length, data, checksum) after the header checksum
LZOP_F_H_FILTER = 0x800  # lzop conf.h: a 4-byte filter number right after the flags


def _lzop_unfilter(data: bytes, n: int) -> bytes:
    """Undo lzop's delta filter on one decompressed block (filter.c t_add1 / t_add, applied per block by x_filter):
    each byte adds the output byte ``n`` before it, modulo 256. t_add (n >= 2) leaves a block of at most n bytes as
    it is; t_add1 (n == 1) does not."""
    if not data or (n >= 2 and len(data) <= n):
        return data
    out = bytearray(data)
    for k in range(n):
        out[k::n] = bytes(itertools.accumulate(data[k::n], lambda a, b: (a + b) & 0xFF))
    return bytes(out)


class Lzop(Handler):
    uses_source_name = True
    name = "lzop"
    magics = [(0, b"\x89LZO\x00\r\n\x1a\n")]
    priority = 60

    def probe(self, f, offset, size):
        try:
            import lzallright  # noqa: F401
        except ImportError:
            return None
        # a real header (version, method, flags, name, first block sizes): the magic alone also appears as a
        # constant in kernels' decompressor tables, and used to be carved there as a stream of its own
        try:
            _lzop_header(f, offset, size)
        except (ValueError, struct.error, OSError):
            return None
        return self.match(offset, None)

    def measure(self, f, offset, size):
        """Compressed length of the stream: the block headers are walked to the end marker (no decoding), so
        magics inside the stream cannot cut it short."""
        try:
            flags, pos = _lzop_header(f, offset, size)
            blocks = 0
            while blocks < 50_000_000:
                f.seek(pos)
                hd = f.read(4)
                if len(hd) < 4:
                    return None
                ulen = struct.unpack(">I", hd)[0]
                if ulen == 0:
                    return pos + 4 - offset
                cb = f.read(4)
                if len(cb) < 4:
                    return None
                clen = struct.unpack(">I", cb)[0]
                if ulen > (64 << 20) or clen > ulen + (ulen >> 4) + 1024:
                    return None
                skip = (4 if flags & 0x1 else 0) + (4 if flags & 0x100 else 0)
                if clen < ulen:
                    skip += (4 if flags & 0x2 else 0) + (4 if flags & 0x200 else 0)
                pos += 8 + skip + clen
                if pos > size:
                    return None
                blocks += 1
        except (ValueError, struct.error, OSError):
            return None
        return None

    def extract(self, src, offset, length, ctx, m):
        from lzallright import LZOCompressor, LZOError

        lzo = LZOCompressor()
        magic = b"\x89LZO\x00\r\n\x1a\n"

        def header(f) -> tuple[int, int]:
            """Read the file header after the magic; returns (flags, filter number)."""
            hdr = f.read(16)
            if len(hdr) < 16:
                raise NotThisFormat("short lzop header")
            version = struct.unpack(">H", hdr[0:2])[0]
            flags_off = 2 + 2 + (2 if version >= 0x0940 else 0) + 1 + (1 if version >= 0x0940 else 0)
            f.seek(-16 + flags_off, 1)
            # field order as lzop's read_header (lzop.c): flags, the filter word (F_H_FILTER), mode, mtime, name,
            # header checksum, then the extra field (F_H_EXTRA_FIELD: length, data, checksum)
            flags = struct.unpack(">I", f.read(4))[0]
            filt = 0
            if flags & LZOP_F_H_FILTER:
                word = f.read(4)
                if len(word) < 4:
                    raise NotThisFormat("short lzop header")
                filt = struct.unpack(">I", word)[0]
                if filt > 16:
                    raise NotThisFormat(f"lzop filter {filt} is not one lzop defines")
            f.read(4)  # mode
            f.read(4)  # mtime low
            if version >= 0x0940:
                f.read(4)  # mtime high
            nb = f.read(1)
            if not nb:
                raise NotThisFormat("short lzop header")
            f.read(nb[0])
            f.read(4)  # header checksum
            if flags & LZOP_F_H_EXTRA_FIELD:
                xh = f.read(4)
                if len(xh) < 4:
                    raise NotThisFormat("short lzop header")
                xl = struct.unpack(">I", xh)[0]
                # seek, not read: a damaged 32-bit length must not allocate it
                f.seek(xl + 4, 1)
            return flags, filt

        def gen():
            with open(src, "rb") as f:
                f.seek(offset + 9)
                produced = 0  # uncompressed bytes the stream has yielded so far, over all the files in it
                while True:
                    flags, filt = header(f)
                    while True:
                        hd = f.read(4)
                        if len(hd) < 4:
                            return
                        ulen = struct.unpack(">I", hd)[0]
                        if ulen == 0:
                            break
                        if ulen > LZOP_MAX_BLOCK:
                            raise ValueError(f"lzop block of {ulen} bytes is larger than the format's maximum")
                        # the decoder sizes its output buffer from this header field: the stream's output so far plus
                        # this block is checked against what the container may produce, before any memory is
                        # committed. The container's bytes are charged only when the file completes, so the running
                        # total is kept here (a 1.8 MB input of many 64 MiB-declared blocks reached 1.3 GB without it).
                        ctx.budget.check("output", produced + ulen)
                        produced += ulen
                        cb = f.read(4)
                        if len(cb) < 4:
                            raise ValueError("lzop block header cut short")
                        clen = struct.unpack(">I", cb)[0]
                        # f.read(clen) allocates clen bytes up front: a declared length of 1.3 GB committed 1.3 GB from
                        # a 1.8 MB input. LZO's worst-case expansion bounds any valid compressed block by its output.
                        if clen > ulen + (ulen >> 4) + 67:
                            raise ValueError(f"lzop block of {clen} compressed bytes cannot hold {ulen} bytes")
                        sum_d = [
                            (zlib.adler32, f.read(4)) if flags & 0x1 else None,  # F_ADLER32_D
                            (zlib.crc32, f.read(4)) if flags & 0x100 else None,  # F_CRC32_D
                        ]
                        sum_c = []
                        if clen < ulen:
                            sum_c = [
                                (zlib.adler32, f.read(4)) if flags & 0x2 else None,  # F_ADLER32_C
                                (zlib.crc32, f.read(4)) if flags & 0x200 else None,  # F_CRC32_C
                            ]
                        blk = f.read(clen)
                        if len(blk) < clen:
                            raise ValueError("lzop block cut short")
                        try:
                            out = blk if clen == ulen else lzo.decompress(blk, output_size_hint=ulen)
                        except LZOError as e:
                            raise ValueError(f"lzop block: {e}") from e
                        if len(out) != ulen:
                            raise ValueError("lzop block decoded to the wrong length")
                        for fn, want in filter(None, sum_c + sum_d):
                            if len(want) < 4:
                                raise ValueError("lzop block checksum cut short")
                        for fn, want in filter(None, sum_c):
                            if fn(blk) & 0xFFFFFFFF != struct.unpack(">I", want)[0]:
                                raise ValueError("lzop block checksum mismatch (compressed data)")
                        out = _lzop_unfilter(out, filt) if filt else out  # lzop sums the data after unfiltering
                        for fn, want in filter(None, sum_d):
                            if fn(out) & 0xFFFFFFFF != struct.unpack(">I", want)[0]:
                                raise ValueError("lzop block checksum mismatch (uncompressed data)")
                        yield out
                    ctx.consumed = f.tell() - offset
                    if (length is not None and ctx.consumed >= length) or f.read(9) != magic:
                        return  # a further file in the stream (a tar split into parts, joined) starts with the magic

        ctx.add_file(_out_name(m, (".lzo", ".tzo")), _GenReader(gen()))

class _GenReader(io.RawIOBase):
    def __init__(self, gen):
        self.gen = gen
        self.buf = b""

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[override]
        while not self.buf:
            try:
                self.buf = next(self.gen)
            except StopIteration:
                return 0
        n = min(len(b), len(self.buf))
        b[:n] = self.buf[:n]
        self.buf = self.buf[n:]
        return n


HANDLERS = [Gzip, Zlib, Bzip2, Xz, LzmaAlone, Lz4Legacy, Lzop]  # zstd and lz4 frames: cod_frames.py
