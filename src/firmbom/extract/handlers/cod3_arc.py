"""ARC (SEA ``.arc``, ARC 5.x and compatible archivers): a chain of members, each ``0x1A``, a method byte, a 13-byte NUL
terminated DOS name, the compressed size (u32), DOS date and time (u16 each), a CRC-16 of the original data (u16) and, for
every method but the oldest, the original size (u32). A method byte of 0 ends the archive.

Layout and methods follow the ARC format as the ``arc`` 5.21 sources and the ``nomarch`` 1.4 notes describe it (no written
specification exists); what is decoded was checked against archives written by ``arc`` 5.21q (Ubuntu package) and read
back by ``nomarch`` 1.4:

* 1 and 2: stored (method 1 is the old header without the original-size field);
* 3: packed, a run-length code (``0x90`` then a count; ``0x90 0x00`` is a literal ``0x90``);
* 8: crunched, a byte with the largest code width, then LZW with codes of 9 up to that width (LSB first, ``256`` clears
  the table, entries start at 257), the result being run-length decoded as method 3;
* 9: squashed, the same LZW with 13-bit codes and no run-length stage.

Codes are written in groups of eight: after a clear code the writer pads to the end of the group, and a group starts
again at every change of the code width. Methods 4 (squeezed), 5 to 7 (old crunch), 10 (crushed) and 11 (distilled)
are named, not decoded: no archiver here writes them, so no output could be checked. Every member is accepted only if
its CRC-16 and size agree with the header.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at

MAGIC = b"\x1a"
MAX_MEMBERS = 1 << 16
CLOSED = {4: "squeezed", 5: "crunched (old, 12-bit)", 6: "crunched (old, with run-length)", 7: "crunched (old, hashed)",
          10: "crushed", 11: "distilled"}
STORED, PACKED, SQUEEZED, CRUNCHED, SQUASHED = 2, 3, 4, 8, 9


class ArcError(ValueError):
    pass


def crc16(data: bytes) -> int:
    crc = 0
    for b in data:
        crc = (crc >> 8) ^ _TABLE[(crc ^ b) & 255]
    return crc


_TABLE = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0xA001 if _c & 1 else _c >> 1
    _TABLE.append(_c)


def unpack_rle(data: bytes, limit: int) -> bytes:
    out = bytearray()
    i, n = 0, len(data)
    last = 0
    while i < n:
        c = data[i]
        i += 1
        if c != 0x90:
            out.append(c)
            last = c
            continue
        if i >= n:
            raise ArcError("run-length code cut short")
        k = data[i]
        i += 1
        if k == 0:
            out.append(0x90)
            last = 0x90
        else:
            out += bytes((last,)) * (k - 1)
        if len(out) > limit:
            raise ArcError("run-length output beyond the member's size")
    return bytes(out)


def lzw(data: bytes, max_bits: int, limit: int) -> bytes:
    """The ARC variant of Unix compress's LZW: LSB-first codes, clear = 256, first entry 257, groups of eight codes."""
    if not 9 <= max_bits <= 13:
        raise ArcError(f"code width {max_bits}")
    out = bytearray()
    nbits = len(data) * 8
    pos = origin = 0
    bits = 9
    table: list[bytes] = [bytes((i,)) for i in range(256)] + [b""]  # 256 is the clear code
    prev = b""
    cap = 1 << max_bits
    while pos + bits <= nbits:
        p = pos >> 3
        c = (int.from_bytes(data[p:p + 3], "little") >> (pos & 7)) & ((1 << bits) - 1)
        pos += bits
        if c == 256:
            g = 8 * bits
            pos = origin + ((pos - origin + g - 1) // g) * g
            origin = pos
            del table[257:]
            bits = 9
            prev = b""
            continue
        if not prev:
            if c > 255:
                raise ArcError("stream starts with a table code")
            s = table[c]
        else:
            if c < len(table):
                s = table[c]
            elif c == len(table):
                s = prev + prev[:1]
            else:
                raise ArcError("code beyond the table")
            if len(table) < cap:
                table.append(prev + s[:1])
        out += s
        if len(out) > limit:
            raise ArcError("output beyond the member's size")
        prev = s
        if len(table) >= (1 << bits) and bits < max_bits:
            bits += 1
            origin = pos
    return bytes(out)


def decode(method: int, raw: bytes, usize: int) -> bytes:
    if method in (1, 2):
        return raw
    if method == PACKED:
        return unpack_rle(raw, usize)
    if method == CRUNCHED:
        if not raw:
            raise ArcError("empty crunched member")
        return unpack_rle(lzw(raw[1:], raw[0], 2 * usize + 64), usize)
    if method == SQUASHED:
        return lzw(raw, 13, usize)
    raise ArcError(f"method {method} ({CLOSED.get(method, 'unknown')}) is not decoded")


def _header(f, pos: int, size: int):
    """(method, name, csize, date, time, crc, osize, header length) or None; None for the end marker and bad data."""
    h = read_at(f, pos, 29)
    if len(h) < 2 or h[0] != 0x1A:
        return None
    method = h[1]
    if method == 0:
        return 0, "", 0, 0, 0, 0, 0, 2
    hl = 25 if method == 1 else 29
    if len(h) < hl or 12 <= method <= 19 or method > 31:
        return None
    nm = h[2:15]
    end = nm.find(b"\0")
    if end < 1 or any(b < 0x20 or b == 0x7F for b in nm[:end]):
        return None
    csize, date, tm, crc = struct.unpack_from("<IHHH", h, 15)
    osize = struct.unpack_from("<I", h, 25)[0] if method != 1 else csize
    if pos + hl + csize > size:
        return None
    return method, nm[:end].decode("cp437"), csize, date, tm, crc, osize, hl


def walk(f, offset: int, size: int):
    """([(offset, header)...], end offset, ended with a marker) of the chain at ``offset``, or None."""
    pos, items = offset, []
    while len(items) < MAX_MEMBERS:
        if pos == size:
            return items, pos, False
        h = _header(f, pos, size)
        if h is None:
            return (items, pos, False) if items else None
        if h[0] == 0:
            return (items, pos + 2, True) if items else None
        items.append((pos, h))
        pos += h[7] + h[2]
    return items, pos, False


class Cod3Arc(Handler):
    name = "arc"
    magics = [(0, MAGIC)]
    carvable = False
    priority = 50
    uses_source_name = False

    def probe(self, f, offset, size):
        w = walk(f, offset, size)
        if w is None:
            return None
        items, end, marker = w
        # a single 0x1A byte is weak evidence: the chain must end at a marker or at the end of the data
        if not marker and end != size:
            return None
        return self.match(offset, end - offset, members=len(items))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            size = offset + (length if length is not None else 1 << 62)
            f.seek(0, 2)
            size = min(size, f.tell())
            w = walk(f, offset, size)
            if w is None:
                raise NotThisFormat("no ARC member header")
            items, end, _marker = w
            for pos, (method, name, csize, _d, _t, crc, osize, hl) in items:
                ctx.check()
                raw = read_at(f, pos + hl, csize)
                if method not in (1, 2, PACKED, CRUNCHED, SQUASHED):
                    ctx.add_other(name, f"arc-method-{method}")
                    ctx.warn(f"{name}: ARC method {method} ({CLOSED.get(method, 'unknown')}) is not decoded")
                    continue
                if osize > ctx.budget.file_room()[0]:
                    ctx.warn(f"{name}: {osize} bytes exceed the file budget")
                    ctx.add_other(name, "arc-over-budget")
                    continue
                if csize and osize > ctx.budget.ratio_cap(csize):
                    ctx.warn(f"skipped {name}: compression ratio too high (ratio budget)")
                    continue
                try:
                    data = decode(method, raw, osize)
                except ArcError as e:
                    ctx.warn(f"{name}: {e}")
                    ctx.add_other(name, "arc-damaged")
                    continue
                if len(data) != osize or crc16(data) != crc:
                    ctx.warn(f"{name}: decoded data does not match the header's size and CRC-16")
                    ctx.add_other(name, "arc-crc-mismatch")
                    continue
                ctx.add_file(name, data)
        ctx.consumed = end - offset


HANDLERS = [Cod3Arc]
