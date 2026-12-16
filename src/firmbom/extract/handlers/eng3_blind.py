"""Formats with no magic, found by decoding (the engine's "blind" hook, ``salvage/blind.py``).

A handler here sets ``blind = True``. The engine offers it only a file nothing else identified (no magic at offset 0,
no leaf format), of firmware level or named like the format (``blind_suffixes``), whose size lies in
``blind_size`` and whose first 64 KiB hold at least ``blind_entropy`` bits per byte. Its ``probe`` then has to decode
the whole input and accept it only on evidence that is not "it decoded":

- Brotli (RFC 7932, https://www.rfc-editor.org/rfc/rfc7932): the stream is complete exactly at the end of the input
  (or before a run of 0x00 / 0xFF padding). A stream that errors, ends early or never finishes is not accepted. The
  format has no checksum, so this is an exact-length test; the probability that noise passes it is negligible for the
  input sizes allowed (at least 32 bytes).
- LZ4 block (https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md), three framings: a 4-byte size prefix that
  equals the decoded length (what ``lz4.block.compress`` writes), a CRC-32 or Adler-32 of the decoded data in the last
  four bytes, or the bare block, which must parse to the very end of the input with at least four matches.

The probe decodes in this process, bounded: Brotli output is counted and dropped (its window is 16 MiB at most) and the
LZ4 reader is pure Python under an output cap. The members are written again by ``extract`` in the isolated worker.
"""

from __future__ import annotations

import io
import struct
import time
import zlib

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from ..codecs import CodecError, lz4block
from .compression import _out_name

BR_STEP = 1 << 12  # input fed to the Brotli decoder at a time: bounds the output of one call
BR_FLOOR = 64 << 20  # output a probe may decode: at least this, or RATIO times the input
RATIO = 50
LZ4_MAX_IN = 8 << 20
PAD = (0x00, 0xFF)
DEADLINE = 30.0  # seconds one probe may decode


def _brotli():
    try:
        import brotli  # type: ignore[import-not-found]
        return brotli
    except ImportError:
        try:
            import brotlicffi as brotli  # type: ignore[import-not-found, no-redef]
            return brotli
        except ImportError:
            return None


def _pad_run(f, offset: int, size: int) -> int:
    """Length of the run of one padding byte value (0x00 or 0xFF) at the end of the input."""
    tail = read_at(f, offset + max(0, size - 4096), min(size, 4096))
    n = 0
    if tail and tail[-1] in PAD:
        v = tail[-1]
        n = len(tail) - len(tail.rstrip(bytes([v])))
    return n


def brotli_decode(f, offset: int, end: int, sink, cap: int) -> int | None:
    """Decode the Brotli stream in [offset, end); ``sink(piece)`` takes the output. Returns the decoded length when the
    stream is complete exactly at ``end``, else None (damaged, short, long, over ``cap``, or over the time limit)."""
    br = _brotli()
    if br is None:
        return None
    d = br.Decompressor()
    pos, total = offset, 0
    t0 = time.monotonic()
    try:
        while pos < end:
            if d.is_finished():
                return None  # the stream ended before the input did
            f.seek(pos)
            chunk = f.read(min(BR_STEP, end - pos))
            if not chunk:
                return None
            pos += len(chunk)
            out = d.process(chunk)
            total += len(out)
            if total > cap or time.monotonic() - t0 > DEADLINE:
                return None
            if out:
                sink(out)
    except Exception:  # noqa: BLE001 - brotli.error and friends: not a Brotli stream
        return None
    return total if d.is_finished() else None


class Brotli(Handler):
    name = "brotli-raw"
    fmt = "brotli"
    uses_source_name = True
    magics: list = []
    carvable = False
    priority = 5
    blind = True
    blind_suffixes = (".br",)
    blind_size = (32, 1 << 30)
    blind_entropy = 6.0  # of the first 64 KiB, when it holds that much (a short stream is lower)

    def probe(self, f, offset, size):
        if _brotli() is None or size < 32:
            return None
        cap = max(BR_FLOOR, RATIO * size)
        ends = [size]
        run = _pad_run(f, offset, size)
        if run:
            ends += [size - run, size - run + 1]
        for end in ends:
            if end < 32:
                continue
            n = brotli_decode(f, offset, offset + end, lambda p: None, cap)
            if n:
                return self.match(offset, end, decoded=n)
        return None

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        end = offset + (length or 0)
        br = _brotli()
        if br is None or not length:
            raise NotThisFormat("brotli module missing")
        tmp = ctx.tempdir() / "out.bin"
        cap = min(ctx.budget_bytes, max(BR_FLOOR, RATIO * length))
        with open(src, "rb") as f, open(tmp, "wb") as out:
            n = brotli_decode(f, offset, end, out.write, cap)
        if n is None or n != m.info.get("decoded"):
            raise NotThisFormat("brotli stream does not decode")
        ctx.consumed = length
        ctx.add_file(_out_name(m, (".br",)), tmp)


# ---------------------------------------------------------------------------------------------------------------
def _trailer_ok(tr: bytes, data: bytes) -> str | None:
    crc, ad = zlib.crc32(data) & 0xFFFFFFFF, zlib.adler32(data) & 0xFFFFFFFF
    for label, want in (("crc32-le", struct.unpack("<I", tr)[0]), ("crc32-be", struct.unpack(">I", tr)[0])):
        if want == crc:
            return label
    for label, want in (("adler32-le", struct.unpack("<I", tr)[0]), ("adler32-be", struct.unpack(">I", tr)[0])):
        if want == ad:
            return label
    return None


def _count_matches(block: bytes) -> int:
    """Sequences of the block that carry a match (a walk without copying)."""
    ip, n, seqs = 0, len(block), 0
    while ip < n:
        token = block[ip]
        ip += 1
        lit = token >> 4
        if lit == 15:
            while ip < n:
                b = block[ip]
                ip += 1
                lit += b
                if b != 255:
                    break
        ip += lit
        if ip >= n:
            break
        ip += 2
        if token & 15 == 15:
            while ip < n:
                b = block[ip]
                ip += 1
                if b != 255:
                    break
        seqs += 1
    return seqs


def lz4_variant(data: bytes, cap: int) -> tuple[str, bytes] | None:
    """(framing, decoded data) of the first framing under which ``data`` is an LZ4 block that something confirms."""
    n = len(data)
    if n < 64:
        return None
    for label, fmt in (("size-prefix-le", "<I"), ("size-prefix-be", ">I")):
        want = struct.unpack_from(fmt, data)[0]
        if 0 < want <= cap:
            try:
                return label, lz4block.decompress(data[4:], cap, want)
            except CodecError:
                pass
    try:
        out = lz4block.decompress(data[:-4], cap)
    except CodecError:
        out = None
    if out:
        how = _trailer_ok(data[-4:], out)
        if how:
            return "trailer-" + how, out
    if n >= 512:
        try:
            out = lz4block.decompress(data, cap)
        except CodecError:
            return None
        if len(out) > n and _count_matches(data) >= 4:
            return "bare", out
    return None


class Lz4Block(Handler):
    name = "lz4-block"
    fmt = "lz4-block"
    uses_source_name = True
    magics: list = []
    carvable = False
    priority = 4
    blind = True
    blind_suffixes = (".lz4",)
    blind_size = (64, LZ4_MAX_IN)
    blind_entropy = 3.0

    def probe(self, f, offset, size):
        if size < 64 or size > LZ4_MAX_IN:
            return None
        data = read_at(f, offset, size)
        got = lz4_variant(data, max(BR_FLOOR, RATIO * size))
        if got is None:
            return None
        return self.match(offset, size, framing=got[0], decoded=len(got[1]))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            data = read_at(f, offset, length or 0)
        got = lz4_variant(data, min(ctx.budget_bytes, max(BR_FLOOR, RATIO * len(data))))
        if got is None or got[0] != m.info.get("framing"):
            raise NotThisFormat("lz4 block does not decode")
        ctx.consumed = len(data)
        ctx.add_file(_out_name(m, (".lz4",)), io.BytesIO(got[1]), length=len(got[1]))
        ctx.meta["framing"] = got[0]


HANDLERS = [Brotli, Lz4Block]
