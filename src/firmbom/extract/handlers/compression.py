"""Single-stream compression formats: gzip, zlib, bzip2, xz, lzma-alone, zstd, lz4, lzop."""

from __future__ import annotations

import bz2
import io
import lzma
import struct
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Callable

from ..base import ExtractContext, Handler, Match, NotThisFormat, Window, read_at

PROBE_IN = 1 << 16


class _Stream(io.RawIOBase):
    """Turns (raw reader, decompressor) into a readable stream; tracks consumed input."""

    def __init__(self, raw: BinaryIO, make: Callable[[], Any], multi: bool = False, unused_attr: str = "unused_data"):
        self.raw = raw
        self.make = make
        self.d = make()
        self.multi = multi
        self.buf = b""
        self.eof = False
        self.consumed = 0
        self.unused_attr = unused_attr
        self.members = 1
        self.error: str | None = None

    def readable(self) -> bool:
        return True

    def _eof_of(self, d: Any) -> bool:
        return bool(getattr(d, "eof", False))

    def readinto(self, b) -> int:  # type: ignore[override]
        while not self.buf and not self.eof:
            chunk = self.raw.read(1 << 18)
            if not chunk:
                self.eof = True
                try:
                    tail = self.d.flush() if hasattr(self.d, "flush") else b""
                except Exception:  # noqa: BLE001
                    tail = b""
                self.buf += tail
                break
            self.consumed += len(chunk)
            snap = self.d.copy() if hasattr(self.d, "copy") else None
            try:
                out = self.d.decompress(chunk)
            except EOFError:
                out = b""
            except Exception as e:  # noqa: BLE001
                # corrupt data or a bad trailer checksum: keep what decodes before the error (the chunk is
                # replayed in small pieces on the saved state) and say so, instead of dropping the file
                self.error = f"{type(e).__name__}: {e}"
                self.buf += _salvage(snap, chunk)
                self.eof = True
                break
            self.buf += out
            if self._eof_of(self.d):
                unused = getattr(self.d, self.unused_attr, b"") or b""
                self.consumed -= len(unused)
                # concatenated gzip members, possibly separated by zero padding; any number of them in the
                # bytes already read
                while True:
                    rest = unused.lstrip(b"\x00")
                    if not (self.multi and rest[:3] == b"\x1f\x8b\x08"):
                        self.eof = True
                        break
                    self.d = self.make()
                    self.members += 1
                    self.consumed += len(unused)
                    try:
                        self.buf += self.d.decompress(rest)
                    except Exception as e:  # noqa: BLE001
                        self.error = f"{type(e).__name__}: {e}"
                        self.eof = True
                        break
                    if not self._eof_of(self.d):
                        break  # the member continues in the next chunk
                    unused = getattr(self.d, self.unused_attr, b"") or b""
                    self.consumed -= len(unused)
        n = min(len(b), len(self.buf))
        b[:n] = self.buf[:n]
        self.buf = self.buf[n:]
        return n


def _salvage(snap: Any, chunk: bytes, step: int = 1024) -> bytes:
    """Output a decompressor yields before it fails on ``chunk``: replay the chunk in small pieces on the state
    saved before it (None when the decompressor cannot be copied)."""
    if snap is None:
        return b""
    out = b""
    for i in range(0, len(chunk), step):
        piece = chunk[i:i + step]
        try:
            ahead = snap.copy()
            out += snap.decompress(piece)
        except Exception:  # noqa: BLE001
            # the failing piece: byte by byte on the state before it, to keep everything decoded ahead of the error
            for j in range(len(piece)):
                try:
                    out += ahead.decompress(piece[j:j + 1])
                except Exception:  # noqa: BLE001
                    break
            break
    return out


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
    d = make()
    snap = d.copy() if hasattr(d, "copy") else None
    try:
        out = d.decompress(data)
    except Exception:  # noqa: BLE001
        # damaged after a good start (a bad trailer checksum): what decodes first still proves the format
        out = _salvage(snap, data)
        return out if len(out) >= max(need, 64) else None
    if len(out) >= need or getattr(d, "eof", False):
        return out
    return None


MEASURE_MAX_OUT = 256 << 20  # longer streams fall back to "ends at the next magic"


def _measure(f: BinaryIO, offset: int, size: int, make: Callable[[], Any], multi: bool = False) -> int | None:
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
                    make: Callable[[], Any], exts: tuple[str, ...], multi: bool = False) -> None:
    with open(src, "rb") as f:
        w = Window(f, offset, length)
        s = _Stream(io.BufferedReader(w, 1 << 18), make, multi=multi)
        ctx.add_file(_out_name(m, exts), io.BufferedReader(s, 1 << 20))
        ctx.consumed = s.consumed if s.eof else None
        if s.error:
            ctx.warn(f"{m.handler}: stream damaged, output kept up to the error ({s.error})")
        elif not _ended(s):
            ctx.warn(f"{m.handler}: stream truncated, output is partial")
        if s.eof and s.consumed == 0:
            raise NotThisFormat("empty stream")


class Gzip(Handler):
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
    name = "bzip2"
    magics = [(0, b"BZh")]
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 10)
        if len(hdr) < 10 or not (0x31 <= hdr[3] <= 0x39) or hdr[4:10] not in (b"1AY&SY", b"\x17rE8P\x90"):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        _stream_extract(src, offset, length, ctx, m, bz2.BZ2Decompressor, (".tbz2", ".bz2", ".bzip2"))

    def measure(self, f, offset, size):
        return _measure(f, offset, size, bz2.BZ2Decompressor)


class Xz(Handler):
    name = "xz"
    magics = [(0, b"\xfd7zXZ\x00")]
    priority = 60

    def probe(self, f, offset, size):
        if _probe_decompress(f, offset, lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ), need=1) is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        _stream_extract(src, offset, length, ctx, m, lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ), (".txz", ".xz"),)

    def measure(self, f, offset, size):
        return _measure(f, offset, size, lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ))


class LzmaAlone(Handler):
    """Legacy .lzma (LZMA-alone) streams, common in kernels and router firmware."""

    name = "lzma"
    # properties byte + a dictionary size: the usual 64 KiB multiples start "00 00", the small ones some SDKs use
    # (16, 32, 48 KiB ...) start "00 40/80/c0 00"; every hit is validated by decoding, so a short magic costs little
    magics = [(0, b"\x5d\x00\x00"), (0, b"\x6d\x00\x00"), (0, b"\x6c\x00\x00"), (0, b"\x5e\x00\x00"),
              (0, b"\x5d\x00\x80\x00"), (0, b"\x5d\x00\x40\x00"), (0, b"\x5d\x00\xc0\x00"),
              (0, b"\x5d\x00\x20\x00"), (0, b"\x5d\x00\x10\x00")]
    priority = 20

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 13)
        if len(hdr) < 13 or hdr[0] >= 225:
            return None
        dict_size = struct.unpack_from("<I", hdr, 1)[0]
        if dict_size < 4096 or dict_size > (1 << 30):
            return None
        usize = struct.unpack_from("<Q", hdr, 5)[0]
        if usize != 0xFFFFFFFFFFFFFFFF and (usize == 0 or usize > (16 << 30)):
            return None
        out = _probe_decompress(f, offset, lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE), need=4096)
        if out is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        _stream_extract(src, offset, length, ctx, m, lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE), (".lzma", ".tlz"))

    def measure(self, f, offset, size):
        return _measure(f, offset, size, lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE))


class Zstd(Handler):
    name = "zstd"
    magics = [(0, b"\x28\xb5\x2f\xfd")]
    priority = 60

    def probe(self, f, offset, size):
        try:
            import zstandard
        except ImportError:
            return None
        if _probe_decompress(f, offset, lambda: zstandard.ZstdDecompressor().decompressobj(), need=1) is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        import zstandard

        with open(src, "rb") as f:
            w = io.BufferedReader(Window(f, offset, length), 1 << 18)
            reader = zstandard.ZstdDecompressor(max_window_size=1 << 31).stream_reader(w, read_across_frames=True)
            ctx.add_file(_out_name(m, (".tzst", ".zst", ".zstd")), reader)


class Lz4Frame(Handler):
    name = "lz4"
    magics = [(0, b"\x04\x22\x4d\x18")]
    priority = 60

    def probe(self, f, offset, size):
        try:
            import lz4.frame  # noqa: F401
        except ImportError:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        import lz4.frame

        with open(src, "rb") as f:
            w = io.BufferedReader(Window(f, offset, length), 1 << 18)
            ctx.add_file(_out_name(m, (".lz4",)), lz4.frame.LZ4FrameFile(w, "rb"))


class Lz4Legacy(Handler):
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


class Lzop(Handler):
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
                clen = struct.unpack(">I", f.read(4))[0]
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
        from lzallright import LZOCompressor

        lzo = LZOCompressor()

        def gen():
            with open(src, "rb") as f:
                try:
                    flags, pos = _lzop_header(f, offset, offset + (length or (1 << 62)))
                except (ValueError, struct.error) as ex:
                    raise NotThisFormat(f"lzop: {ex}") from ex
                f.seek(pos)
                while True:
                    hd = f.read(4)
                    if len(hd) < 4:
                        return
                    ulen = struct.unpack(">I", hd)[0]
                    if ulen == 0:
                        ctx.consumed = f.tell() - offset
                        return
                    clen = struct.unpack(">I", f.read(4))[0]
                    if flags & 0x1:  # F_ADLER32_D
                        f.read(4)
                    if flags & 0x100:  # F_CRC32_D
                        f.read(4)
                    if clen < ulen:
                        if flags & 0x2:
                            f.read(4)
                        if flags & 0x200:
                            f.read(4)
                    blk = f.read(clen)
                    yield blk if clen == ulen else lzo.decompress(blk, output_size_hint=ulen)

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


HANDLERS = [Gzip, Zlib, Bzip2, Xz, LzmaAlone, Zstd, Lz4Frame, Lz4Legacy, Lzop]
