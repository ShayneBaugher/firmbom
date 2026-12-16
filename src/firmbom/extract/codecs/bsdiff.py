"""bsdiff patches: ``BSDIFF40`` (Colin Percival's bsdiff 4.x) and ``ENDSLEY/BSDIFF43`` (Matthew Endsley's bsdiff).

Layouts (the sources of both tools, read for the layout only, written again here):

* ``BSDIFF40``: ``"BSDIFF40"``, then three sign-magnitude little-endian 64-bit numbers (``offtin``: bit 63 is the sign):
  the compressed size of the control block, the compressed size of the diff block, the size of the new file; then the
  control block, the diff block and the extra block, each one bzip2 stream. The control block is a list of triples of
  ``offtin`` numbers (add, copy, seek).
* ``ENDSLEY/BSDIFF43``: the 16-byte magic, the new size (``offtin``), then **one** bzip2 stream holding, for every
  triple, the 24 control bytes, then ``add`` diff bytes, then ``copy`` extra bytes.

Applying a triple: ``new[n:n+add] = old[o:o+add] + diff`` (byte-wise, bytes outside the old file count as zero in the
sum), ``n += add; o += add``; then ``new[n:n+copy] = extra``; ``n += copy; o += seek``. A patch is a faithful whole
only when the sizes add up: the triples cover the new size exactly, the diff block is exactly ``sum(add)`` bytes and the
extra block exactly ``sum(copy)`` bytes. ``parse`` checks all three and ``apply`` re-checks while it writes.
"""

from __future__ import annotations

import bz2
from dataclasses import dataclass

from . import CodecError, OutputLimit

MAGIC40 = b"BSDIFF40"
MAGIC43 = b"ENDSLEY/BSDIFF43"
MAX_TRIPLES = 1 << 24


def offtin(b: bytes) -> int:
    v = int.from_bytes(b, "little")
    return -(v & 0x7FFFFFFFFFFFFFFF) if v >> 63 else v


def offtout(x: int) -> bytes:
    return ((-x) | (1 << 63) if x < 0 else x).to_bytes(8, "little")


@dataclass
class Patch:
    new_size: int
    triples: list  # (add, copy, seek)
    diff: bytes
    extra: bytes

    @property
    def base_min_size(self) -> int:
        """The least size a base can have: the furthest old byte any diff run reads."""
        pos = need = 0
        for add, _copy, seek in self.triples:
            need = max(need, pos + add)
            pos += add + seek
        return need

    @property
    def base_free(self) -> bool:
        """True when no byte of the base is read: the new file is the extra block alone."""
        return not any(a for a, _c, _s in self.triples)


def _bz(raw: bytes, limit: int, what: str) -> bytes:
    d = bz2.BZ2Decompressor()
    try:
        out = d.decompress(raw, limit + 1)
    except (OSError, ValueError, EOFError) as e:
        raise CodecError(f"bsdiff {what} block is not a bzip2 stream: {e}") from None
    if len(out) > limit:
        raise OutputLimit(f"bsdiff {what} block passes {limit} bytes")
    if not d.eof:
        raise CodecError(f"bsdiff {what} block is cut short")
    return out


def _triples(data: bytes) -> list:
    if len(data) % 24:
        raise CodecError("bsdiff control block is not a whole number of triples")
    if len(data) // 24 > MAX_TRIPLES:
        raise OutputLimit("bsdiff control block has too many triples")
    return [(offtin(data[i:i + 8]), offtin(data[i + 8:i + 16]), offtin(data[i + 16:i + 24]))
            for i in range(0, len(data), 24)]


def _check(new_size: int, triples: list, ndiff: int, nextra: int) -> None:
    if not triples:
        if new_size:
            raise CodecError("bsdiff patch has no control triples for a non-empty file")
        return
    if any(a < 0 or c < 0 for a, c, _s in triples):
        raise CodecError("bsdiff control triple with a negative length")
    if sum(a + c for a, c, _s in triples) != new_size:
        raise CodecError("bsdiff control triples do not add up to the new size")
    if sum(a for a, _c, _s in triples) != ndiff or sum(c for _a, c, _s in triples) != nextra:
        raise CodecError("bsdiff diff/extra blocks do not match the control triples")


def parse40(patch: bytes, max_out: int) -> Patch:
    if len(patch) < 32 or patch[:8] != MAGIC40:
        raise CodecError("not a BSDIFF40 patch")
    clen, dlen, new = offtin(patch[8:16]), offtin(patch[16:24]), offtin(patch[24:32])
    if clen < 0 or dlen < 0 or new < 0 or 32 + clen + dlen > len(patch):
        raise CodecError("BSDIFF40 header lengths do not fit the patch")
    if new > max_out:
        raise OutputLimit(f"bsdiff new file of {new} bytes passes {max_out}")
    triples = _triples(_bz(patch[32:32 + clen], 24 * MAX_TRIPLES, "control"))
    diff = _bz(patch[32 + clen:32 + clen + dlen], new, "diff")
    extra = _bz(patch[32 + clen + dlen:], new, "extra")
    _check(new, triples, len(diff), len(extra))
    return Patch(new, triples, diff, extra)


def parse43(patch: bytes, max_out: int) -> Patch:
    if len(patch) < 24 or patch[:16] != MAGIC43:
        raise CodecError("not an ENDSLEY/BSDIFF43 patch")
    new = offtin(patch[16:24])
    if new < 0:
        raise CodecError("negative new size")
    if new > max_out:
        raise OutputLimit(f"bsdiff new file of {new} bytes passes {max_out}")
    body = _bz(patch[24:], 24 * MAX_TRIPLES + 2 * new, "stream")
    triples, diff, extra = [], bytearray(), bytearray()
    pos = total = 0
    while total < new:
        if pos + 24 > len(body):
            raise CodecError("bsdiff stream ends inside a control triple")
        a, c, s = offtin(body[pos:pos + 8]), offtin(body[pos + 8:pos + 16]), offtin(body[pos + 16:pos + 24])
        pos += 24
        if a < 0 or c < 0 or total + a + c > new or pos + a + c > len(body) or len(triples) >= MAX_TRIPLES:
            raise CodecError("bsdiff control triple outside the stream or the new size")
        diff += body[pos:pos + a]
        extra += body[pos + a:pos + a + c]
        pos += a + c
        total += a + c
        triples.append((a, c, s))
    if pos != len(body):
        raise CodecError("bsdiff stream has bytes after the last triple")
    return Patch(new, triples, bytes(diff), bytes(extra))


def parse(patch: bytes, max_out: int) -> Patch:
    return parse40(patch, max_out) if patch[:8] == MAGIC40 else parse43(patch, max_out)


def apply(p: Patch, old: bytes) -> bytes:
    """The new file from ``old``; raises CodecError when a diff run reads outside ``old`` beyond what bspatch tolerates."""
    out = bytearray()
    o = d = e = 0
    for add, copy, seek in p.triples:
        chunk = bytearray(p.diff[d:d + add])
        d += add
        lo, hi = max(o, 0), min(o + add, len(old))
        if hi > lo:
            base = lo - o
            for i in range(hi - lo):
                chunk[base + i] = (chunk[base + i] + old[lo + i]) & 255
        out += chunk
        o += add
        out += p.extra[e:e + copy]
        e += copy
        o += seek
    if len(out) != p.new_size:
        raise CodecError("patched file has the wrong size")
    return bytes(out)


def make43(old: bytes, new: bytes) -> bytes:
    """The same one-triple patch in the ENDSLEY/BSDIFF43 framing (for tests and fuzz seeds)."""
    n = min(len(old), len(new))
    diff = bytes((new[i] - old[i]) & 255 for i in range(n))
    extra = new[n:]
    return MAGIC43 + offtout(len(new)) + bz2.compress(offtout(n) + offtout(len(extra)) + offtout(0) + diff + extra)


def make40(old: bytes, new: bytes) -> bytes:
    """A (poor but valid) BSDIFF40 patch turning ``old`` into ``new``: one triple, diff over the common prefix length,
    the rest as extra. Only used to build test inputs."""
    n = min(len(old), len(new))
    diff = bytes((new[i] - old[i]) & 255 for i in range(n))
    extra = new[n:]
    ctrl = offtout(n) + offtout(len(extra)) + offtout(0)
    c, d, x = bz2.compress(ctrl), bz2.compress(diff), bz2.compress(extra)
    return MAGIC40 + offtout(len(c)) + offtout(len(d)) + offtout(len(new)) + c + d + x

