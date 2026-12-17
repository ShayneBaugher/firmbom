"""PNG and JPEG images inside a blob that is not an image (a protobuf with its picture as a ``bytes`` field).

A file that starts with an image is named by ``identify.leaf_format``; these handlers exist for the carve: the PNG and the
JPEG that sit at some offset of an unknown blob (the geoid height tiles of an Android system image are a protobuf message
holding a JPEG, then a PNG) were not found, and the zlib stream of the PNG's pixel data was carved instead, leaving
the picture itself as an unexplained region. A match is accepted only when the whole image parses to its end:

* PNG (ISO/IEC 15948, W3C PNG 1.2): signature, an IHDR of 13 bytes with legal fields first, every chunk's CRC-32,
  ending at IEND. The match length is the end of IEND.
* JPEG (ITU-T T.81 / ISO 10918-1): SOI, then marker segments by their lengths; a frame header (SOF) with a legal
  precision and size before the first scan (SOS); entropy-coded data up to the next marker that is not a stuffed
  zero or a restart; ending at EOI. The match length is the end of EOI.

They never match at the start of the input (that is a file of its own: the leaf formats name it), so no image file
changes its name. ``extract`` is never called by the engine: a carved image becomes an ordinary leaf of its parent.
"""

from __future__ import annotations

import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

PNG_SIG = b"\x89PNG\r\n\x1a\n"
MAX_IMAGE = 64 << 20
MAX_CHUNKS = 100_000
BLOCK = 1 << 20

_PNG_COLOR_DEPTHS = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}


def png_length(f, offset: int, size: int) -> int | None:
    """The length of the PNG at ``offset`` when it parses to IEND with every CRC right, else None."""
    limit = min(size - offset, MAX_IMAGE)
    if limit < 8 + 25 + 12 or read_at(f, offset, 8) != PNG_SIG:
        return None
    pos = 8
    first = True
    for _ in range(MAX_CHUNKS):
        if pos + 12 > limit:
            return None
        head = read_at(f, offset + pos, 8)
        length, ctype = struct.unpack(">I4s", head)
        if length > limit - pos - 12 or not ctype.isalpha():
            return None
        if first:
            if ctype != b"IHDR" or length != 13:
                return None
            ihdr = read_at(f, offset + pos + 8, 13)
            width, height, depth, color, comp, filt, interlace = struct.unpack(">IIBBBBB", ihdr)
            if not (0 < width < 1 << 31 and 0 < height < 1 << 31 and depth in _PNG_COLOR_DEPTHS.get(color, ())
                    and comp == 0 and filt == 0 and interlace in (0, 1)):
                return None
            first = False
        crc = zlib.crc32(ctype)
        done = 0
        while done < length:
            part = read_at(f, offset + pos + 8 + done, min(BLOCK, length - done))
            if not part:
                return None
            crc = zlib.crc32(part, crc)
            done += len(part)
        stored = read_at(f, offset + pos + 8 + length, 4)
        if len(stored) != 4 or struct.unpack(">I", stored)[0] != crc & 0xFFFFFFFF:
            return None
        pos += 12 + length
        if ctype == b"IEND":
            return pos if length == 0 else None
    return None


_SOF = frozenset(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}  # frame headers (DHT, JPG and DAC are not)
_STANDALONE = frozenset({0x01, *range(0xD0, 0xD8)})  # TEM and the restart markers carry no length


def jpeg_length(f, offset: int, size: int) -> int | None:
    """The length of the JPEG at ``offset`` when its segments and scans parse to EOI, else None."""
    limit = min(size - offset, MAX_IMAGE)
    if limit < 20 or read_at(f, offset, 2) != b"\xff\xd8":
        return None
    pos = 2
    seen_sof = seen_sos = False
    first = True
    buf = b""
    buf_at = -1
    while pos + 2 <= limit:
        if not (buf_at <= pos and pos + 4 <= buf_at + len(buf)):
            buf = read_at(f, offset + pos, BLOCK)
            buf_at = pos
        i = pos - buf_at
        if buf[i] != 0xFF:
            return None
        marker = buf[i + 1]
        if marker == 0xFF:  # fill byte before a marker
            pos += 1
            continue
        if marker == 0xD9:  # EOI
            return pos + 2 if seen_sof and seen_sos else None
        if marker in _STANDALONE:
            pos += 2
            continue
        if marker == 0xD8 or marker == 0x00:
            return None
        if first and not (0xE0 <= marker <= 0xEF or marker in (0xDB, 0xFE) or marker in _SOF):
            return None
        first = False
        if i + 4 > len(buf):
            return None
        (seg,) = struct.unpack_from(">H", buf, i + 2)
        if seg < 2 or pos + 2 + seg > limit:
            return None
        if marker in _SOF:
            body = read_at(f, offset + pos + 4, 6)
            if seg < 8 or len(body) < 6:
                return None
            precision, height, width, comps = struct.unpack(">BHHB", body)
            if precision not in (8, 12, 16) or height == 0 or width == 0 or not 1 <= comps <= 4:
                return None
            seen_sof = True
        pos += 2 + seg
        if marker == 0xDA:  # SOS: entropy-coded data follows, up to the next marker that is not a stuffed zero or restart
            if not seen_sof:
                return None
            seen_sos = True
            pos = _skip_scan(f, offset, pos, limit)
            if pos is None:
                return None
    return None


def _skip_scan(f, offset: int, pos: int, limit: int) -> int | None:
    """The offset of the marker that ends the entropy-coded data starting at ``pos`` (0xFF 0x00 and restarts are data)."""
    while pos < limit:
        chunk = read_at(f, offset + pos, min(BLOCK, limit - pos))
        if len(chunk) < 2:
            return None
        i = 0
        while True:
            i = chunk.find(b"\xff", i)
            if i == -1 or i + 1 >= len(chunk):
                break
            nxt = chunk[i + 1]
            if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                i += 1 if nxt == 0xFF else 2
                continue
            return pos + i
        pos += len(chunk) if i == -1 else i  # a lone 0xFF at the end of the block starts the next one
    return None


class _CarveOnlyImage(Handler):
    carvable = True
    priority = 30
    fmt = "image"

    def extract(self, src, offset, length, ctx, m):
        raise NotThisFormat("carved images are leaves of their parent; nothing to unpack")


class PngInBlob(_CarveOnlyImage):
    name = "png-in-blob"
    magics = [(0, PNG_SIG)]

    def probe(self, f, offset, size):
        if offset == 0:
            return None  # a file that is a PNG is named by leaf_format
        n = png_length(f, offset, size)
        return self.match(offset, n) if n else None


class JpegInBlob(_CarveOnlyImage):
    name = "jpeg-in-blob"
    magics = [(0, b"\xff\xd8\xff")]

    @staticmethod
    def header_ok(head: bytes) -> bool:
        """SOI and a first marker a JPEG may start with (APPn, DQT, COM, a frame header)."""
        return len(head) >= 4 and head[:3] == b"\xff\xd8\xff" and (
            0xE0 <= head[3] <= 0xEF or head[3] in (0xDB, 0xFE) or head[3] in _SOF)

    carve_prefilter = header_ok

    def probe(self, f, offset, size):
        if offset == 0:
            return None
        n = jpeg_length(f, offset, size)
        return self.match(offset, n) if n else None


HANDLERS = [PngInBlob, JpegInBlob]
