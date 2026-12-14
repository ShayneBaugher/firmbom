"""More compression formats: Unix compress (.Z, LZW), Snappy framed streams, Pack200 (reported), UPX (reported).

* ``.Z`` ("\\x1f\\x9d"): LZW with 9..16-bit codes, optional block mode (clear code 256), fully decoded.
* Snappy framing format ("\\xff\\x06\\x00\\x00sNaPpY"): the chunks are decoded (compressed and uncompressed chunks),
  each chunk's masked CRC-32C is checked. A raw Snappy block has no signature, so only ``snappy_decompress`` (used
  by the framed reader) exists for it, there is no carver.
* Pack200 ("\\xca\\xfe\\xd0\\x0d"): recognised and reported with its version; the format needs a full Java class-file
  rebuilder and is not decoded.
* UPX: an ELF or PE executable carrying the UPX pack header is reported as packed with the method and sizes
  (``rar-sfx`` style appended-archive hook in the engine); it is not unpacked.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .compression import _out_name

LZW_MAX_OUT_PROBE = 1 << 16


class LzwError(ValueError):
    pass


def unlzw(data: bytes, maxbits: int, block: bool, limit: int) -> bytes:
    """Decode the body of a ``.Z`` file (after the 3-byte header); stops cleanly at the end of the data."""
    size = 1 << maxbits
    prefix = [0] * size
    suffix = list(range(256)) + [0] * (size - 256)
    out = bytearray()
    n_bits = 9
    maxcode = (1 << n_bits) - 1
    free_ent = 257 if block else 256
    total = len(data) * 8
    pos = 0
    gstart = 0  # codes come in groups of 8; a width change or clear realigns to the end of the current group
    old = -1
    fin = 0
    frombytes = int.from_bytes
    while True:
        if free_ent > maxcode:
            step = n_bits << 3
            pos = gstart + -(-(pos - gstart) // step) * step
            gstart = pos
            n_bits += 1
            maxcode = size if n_bits == maxbits else (1 << n_bits) - 1
        if pos + n_bits > total:
            break
        byte = pos >> 3
        code = (frombytes(data[byte:byte + 3], "little") >> (pos & 7)) & ((1 << n_bits) - 1)
        pos += n_bits
        if old == -1:
            if code >= 256:
                raise LzwError("first code is not a literal")
            fin = old = code
            out.append(code)
            continue
        if code == 256 and block:
            step = n_bits << 3
            pos = gstart + -(-(pos - gstart) // step) * step
            gstart = pos
            n_bits = 9
            maxcode = 511
            free_ent = 256
            continue
        incode = code
        tail = b""
        if code >= free_ent:
            if code > free_ent:
                raise LzwError("invalid LZW code")
            tail = bytes((fin,))
            code = old
        stack = []
        while code >= 256:
            stack.append(suffix[code])
            code = prefix[code]
        fin = code
        out.append(code)
        stack.reverse()
        out += bytes(stack)
        out += tail
        if len(out) > limit:
            raise LzwError("output exceeds the budget")
        if free_ent < size:
            prefix[free_ent] = old
            suffix[free_ent] = fin
            free_ent += 1
        old = incode
    return bytes(out)


class UnixCompress(Handler):
    uses_source_name = True
    name = "compress"
    fmt = "compress"
    magics = [(0, b"\x1f\x9d")]
    priority = 58

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, 3)
        if len(hdr) < 3 or hdr[2] & 0x60 or not 9 <= (hdr[2] & 0x1F) <= 16:
            return None
        body = read_at(f, offset + 3, 1 << 14)
        if len(body) < 2:
            return None
        try:
            out = unlzw(body, hdr[2] & 0x1F, bool(hdr[2] & 0x80), LZW_MAX_OUT_PROBE << 4)
        except LzwError:
            return None
        if len(out) < 1:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(offset)
            data = f.read(length) if length is not None else f.read()
        if data[:2] != b"\x1f\x9d" or len(data) < 3:
            raise NotThisFormat("not a .Z stream")
        limit = ctx.budget.file_room()[0]
        try:
            out = unlzw(data[3:], data[2] & 0x1F, bool(data[2] & 0x80), limit)
            ok = True
        except LzwError as e:
            if "budget" in str(e):
                raise ctx.budget.overrun(*ctx.budget.file_room()[1:]) from None
            ctx.warn(f"compress stream damaged: {e}")
            ok = False
            out = b""
        if ok or out:
            ctx.add_file(_out_name(m, (".taz", ".z")), out)
        else:
            ctx.add_other(_out_name(m, (".taz", ".z")), "compress-damaged")
        ctx.consumed = len(data)


# ------------------------------------------------------------------------------------------------ snappy
class SnappyError(ValueError):
    pass


def snappy_decompress(data: bytes, limit: int = 1 << 30) -> bytes:
    """Decode one raw Snappy block (varint length preamble, then literal and copy elements)."""
    pos = 0
    n = 0
    shift = 0
    while True:
        if pos >= len(data) or shift > 35:
            raise SnappyError("bad length preamble")
        b = data[pos]
        pos += 1
        n |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            break
    if n > limit:
        raise SnappyError("uncompressed length exceeds the limit")
    out = bytearray()
    ln = len(data)
    while pos < ln:
        tag = data[pos]
        pos += 1
        t = tag & 3
        if t == 0:
            v = tag >> 2
            if v >= 60:
                nb = v - 59
                if pos + nb > ln:
                    raise SnappyError("truncated literal length")
                v = int.from_bytes(data[pos:pos + nb], "little")
                pos += nb
            v += 1
            if pos + v > ln:
                raise SnappyError("literal runs past the data")
            out += data[pos:pos + v]
            pos += v
        else:
            if t == 1:
                if pos >= ln:
                    raise SnappyError("truncated copy")
                length = 4 + ((tag >> 2) & 7)
                off = ((tag >> 5) << 8) | data[pos]
                pos += 1
            elif t == 2:
                if pos + 2 > ln:
                    raise SnappyError("truncated copy")
                length = (tag >> 2) + 1
                off = int.from_bytes(data[pos:pos + 2], "little")
                pos += 2
            else:
                if pos + 4 > ln:
                    raise SnappyError("truncated copy")
                length = (tag >> 2) + 1
                off = int.from_bytes(data[pos:pos + 4], "little")
                pos += 4
            if off == 0 or off > len(out):
                raise SnappyError("copy offset outside the output")
            s = len(out) - off
            if off >= length:
                out += out[s:s + length]
            else:
                out += (out[s:] * (length // off + 1))[:length]
        if len(out) > n:
            raise SnappyError("output longer than the declared length")
    if len(out) != n:
        raise SnappyError("output shorter than the declared length")
    return bytes(out)


_CRC32C = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0x82F63B78 if _c & 1 else _c >> 1
    _CRC32C.append(_c)
del _i, _c


def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    tab = _CRC32C
    for b in data:
        c = tab[(c ^ b) & 255] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def _masked(crc: int) -> int:
    return ((((crc >> 15) | (crc << 17)) & 0xFFFFFFFF) + 0xA282EAD8) & 0xFFFFFFFF


SNAPPY_ID = b"\xff\x06\x00\x00sNaPpY"


class SnappyFramed(Handler):
    uses_source_name = True
    name = "snappy"
    fmt = "snappy"
    magics = [(0, SNAPPY_ID)]
    priority = 60

    def probe(self, f, offset, size):
        return self.match(offset, None) if read_at(f, offset, 10) == SNAPPY_ID else None

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(offset)
            data = f.read(length) if length is not None else f.read()
        room = ctx.budget.file_room()[0]
        out = bytearray()
        pos = 0
        verify = len(data) <= 32 << 20
        try:
            while pos + 4 <= len(data):
                t = data[pos]
                ln = int.from_bytes(data[pos + 1:pos + 4], "little")
                body = data[pos + 4:pos + 4 + ln]
                if len(body) < ln:
                    raise SnappyError("truncated chunk")
                pos += 4 + ln
                if t in (0x00, 0x01):
                    if ln < 4:
                        raise SnappyError("chunk too short")
                    want = struct.unpack_from("<I", body)[0]
                    chunk = snappy_decompress(body[4:], 1 << 24) if t == 0 else body[4:]
                    if verify and _masked(crc32c(chunk)) != want:
                        raise SnappyError("chunk CRC-32C mismatch")
                    out += chunk
                    if len(out) > room:
                        raise ctx.budget.overrun(*ctx.budget.file_room()[1:])
                elif t == 0xFF:
                    if body != b"sNaPpY":
                        raise SnappyError("bad stream identifier")
                elif 0x02 <= t <= 0x7F:
                    raise SnappyError(f"reserved unskippable chunk type {t:#x}")
            if pos != len(data):
                ctx.warn("snappy stream: trailing bytes after the last chunk")
        except SnappyError as e:
            ctx.warn(f"snappy stream damaged after {len(out)} bytes: {e}")
        name = _out_name(m, (".sz", ".snappy"))
        ctx.add_file(name, bytes(out))
        ctx.consumed = pos


# ------------------------------------------------------------------------------------------------ pack200
class Pack200(Handler):
    name = "pack200"
    fmt = "pack200"
    magics = [(0, b"\xca\xfe\xd0\x0d")]
    priority = 60

    def probe(self, f, offset, size):
        h = read_at(f, offset, 6)
        # archive_minver / archive_majver: 150.x (JSR 200 and Java 6+: 150.7, 160.1 ...)
        if len(h) < 6 or h[4] > 9 or not 150 <= h[5] <= 170:
            return None
        return self.match(offset, None, minor=h[4], major=h[5])

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        ctx.add_other("pack200", "pack200")
        ctx.warn(f"Pack200 archive (version {m.info['major']}.{m.info['minor']}) is recognised but not unpacked "
                 "(it is a Java class-file archive transform)")
        ctx.meta["pack200_version"] = f"{m.info['major']}.{m.info['minor']}"
        ctx.consumed = length


# ------------------------------------------------------------------------------------------------ UPX
UPX_METHODS = {2: "NRV2B-LE32", 3: "NRV2B-8", 4: "NRV2B-LE16", 5: "NRV2D-LE32", 6: "NRV2D-8", 7: "NRV2D-LE16",
               8: "NRV2E-LE32", 9: "NRV2E-8", 10: "NRV2E-LE16", 14: "LZMA", 15: "deflate"}


class UpxPacked(Handler):
    """An executable packed with UPX: reported (packer, method, sizes), not unpacked. Used through the engine's
    appended-archive hook for executables no other handler claims."""

    name = "upx"
    fmt = "upx"
    magics: list = []
    carvable = False
    appended = True  # tried by the engine's appended-archive pass (lowest priority: it only reports)
    priority = 5

    def probe(self, f, offset, size):
        if offset != 0 or size < 512:
            return None
        head = read_at(f, 0, 4)
        if head[:4] != b"\x7fELF" and head[:2] != b"MZ":
            return None
        window = read_at(f, 0, 4096)
        tail = read_at(f, max(0, size - 4096), 4096) if size > 4096 else b""
        if head[:2] == b"MZ" and b"UPX0" not in window and b"UPX1" not in window and b"UPX!" not in window + tail:
            return None
        if head[:4] == b"\x7fELF" and b"UPX!" not in window + tail:
            return None
        info = None
        for blob in (tail, window):
            i = blob.rfind(b"UPX!")
            while i >= 0:
                if i + 32 <= len(blob):
                    ver, fmt_, meth, lvl = blob[i + 4:i + 8]
                    u_adler, c_adler, u_len, c_len, u_file = struct.unpack_from("<IIIII", blob, i + 8)
                    if meth in UPX_METHODS and 0 < c_len <= size and u_len >= c_len // 2 and u_len < (1 << 31):
                        info = {"upx_version": ver, "format": fmt_, "method": UPX_METHODS[meth], "level": lvl,
                                "packed_len": c_len, "unpacked_len": u_len}
                        break
                i = blob.rfind(b"UPX!", 0, i)
            if info:
                break
        if info is None:
            if b"UPX0" in window and b"UPX1" in window:
                info = {"method": "unknown"}
            else:
                return None
        return self.match(0, size, **info)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        info = dict(m.info)
        ctx.meta["upx"] = info
        ctx.add_other("upx-packed", "upx-packed")
        why = (f"method {info.get('method')}, {info.get('packed_len', '?')} packed bytes -> "
               f"{info.get('unpacked_len', '?')} unpacked")
        ctx.warn(f"UPX-packed executable ({why}): the program code is compressed and is not unpacked")


HANDLERS = [UnixCompress, SnappyFramed, Pack200, UpxPacked]
