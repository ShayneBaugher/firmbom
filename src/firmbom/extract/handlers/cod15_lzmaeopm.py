"""LZMA-alone (``.lzma``) streams whose header states the size and that also end with the end marker.

Layout: the LZMA file format (https://github.com/tukaani-project/xz/blob/master/doc/lzma-file-format.txt): properties byte,
dictionary size, 8-byte uncompressed size (all ones = unknown), then the LZMA data. A known size and an end-of-payload marker
may both be present; liblzma 5.4 and later accept that, older ones (the 5.2 that some Python builds bundle) report "Corrupt
input data", so the same file opened on one machine and not on another. This handler takes only streams the ``lzma-alone``
handler's decoder refuses, decodes the payload with liblzma's raw LZMA1 decoder (which stops at the marker) and accepts the
result only when its length equals the size the header states. The dictionary is capped as in ``cod_xz``.
"""

from __future__ import annotations

import io
import lzma
import struct
from typing import Any

from ..base import NotThisFormat, Window, read_at
from .compression import MEASURE_MAX_OUT, LzmaAlone, _lzma_alone, _out_name, _probe_decompress, _Stream

HANDLERS: list = []

UNKNOWN = 0xFFFFFFFFFFFFFFFF
DICT_CAP = 256 << 20


class KnownEopmDecoder:
    """Decoder object in the shape ``compression._Stream`` expects (decompress, eof, needs_input, unused_data)."""

    def __init__(self) -> None:
        self.head = b""
        self.d: Any = None
        self.usize = 0
        self.total = 0

    def _start(self) -> None:
        h = self.head
        props, dsize, self.usize = h[0], struct.unpack_from("<I", h, 1)[0], struct.unpack_from("<Q", h, 5)[0]
        if props >= 225 or self.usize == UNKNOWN or not 4096 <= dsize <= DICT_CAP:
            raise lzma.LZMAError("header is not a known-size LZMA-alone header")
        lc, rest = props % 9, props // 9
        self.d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
            {"id": lzma.FILTER_LZMA1, "lc": lc, "lp": rest % 5, "pb": rest // 5, "dict_size": dsize}])

    def decompress(self, data: bytes, max_length: int = -1) -> bytes:
        if self.d is None:
            self.head += data
            if len(self.head) < 13:
                return b""
            data = self.head[13:]
            self._start()
        out = self.d.decompress(data, max_length)
        self.total += len(out)
        if self.total > self.usize or (self.d.eof and self.total != self.usize):
            raise lzma.LZMAError("the payload's length is not the size the header states")
        return out

    @property
    def eof(self) -> bool:
        return self.d is not None and self.d.eof

    @property
    def needs_input(self) -> bool:
        return self.d is None or self.d.needs_input

    @property
    def unused_data(self) -> bytes:
        return self.d.unused_data if self.d is not None else b""


class LzmaKnownEopm(LzmaAlone):
    name = "lzma-known-eopm"
    fmt = "lzma"
    priority = 21  # tried before lzma-alone (20), which declines nothing it can decode: this one declines those
    carve_prefilter = staticmethod(LzmaAlone.header_ok)

    @staticmethod
    def _known(hdr: bytes) -> bool:
        return len(hdr) >= 13 and struct.unpack_from("<Q", hdr, 5)[0] != UNKNOWN

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 13)
        if not self.header_ok(hdr) or not self._known(hdr):
            return None
        if _probe_decompress(f, offset, _lzma_alone, need=4096) is not None:
            return None  # the standard decoder reads it: the other handler's
        if struct.unpack_from("<I", hdr, 1)[0] > DICT_CAP:
            return None
        out = _probe_decompress(f, offset, KnownEopmDecoder, need=4096)
        if out is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            s = _Stream(io.BufferedReader(Window(f, offset, length), 1 << 18), KnownEopmDecoder)
            ctx.add_file(_out_name(m, (".lzma", ".tlz")), io.BufferedReader(s, 1 << 20))
            if not s.d.eof:
                ctx.warn("compressed stream ended before its end marker")
            ctx.consumed = s.consumed if s.eof else None
            if s.eof and s.consumed == 0:
                raise NotThisFormat("empty stream")

    def measure(self, f, offset, size):
        try:
            s = _Stream(io.BufferedReader(Window(f, offset, size - offset), 1 << 18), KnownEopmDecoder)
            out, buf = 0, bytearray(1 << 20)
            while out < MEASURE_MAX_OUT:
                n = s.readinto(buf)
                if not n:
                    break
                out += n
        except Exception:  # noqa: BLE001 - LZMAError: not a stream this decoder reads
            return None
        return s.consumed if s.eof and s.consumed > 0 and s.d.eof else None


HANDLERS = [LzmaKnownEopm]
