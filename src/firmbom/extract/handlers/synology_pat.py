"""Synology DSM update package (.pat) in its signed, encrypted layout.

Recognised from the file start (structure, not a single byte test):

    offset 0   4 bytes: one arbitrary byte, then 0xAD 0xBE 0xEF (the first byte varies between builds)
    offset 4   uint32 little-endian H: the length of the header that follows
    offset 8   H bytes of MessagePack: a top-level array whose first element is a 32-byte binary (a digest)
               and whose second element is an array of [uint size, 32-byte binary] pairs, one per payload entry;
               the array ends inside the H bytes (the rest of H is padding)
    offset 8+H the payload: the sum of the entry sizes, with no further structure in the clear

The header is read in full (bounded by MAX_HEADER and the file size). Entry names are not present in the clear in
the layouts seen here (the pairs hold only a size and a digest), so the header yields entry count and sizes as
facts. The payload is high-entropy and is not decoded: the signed/encrypted layout is recognised and reported,
and the payload bytes are counted as consumed by this container (they are not carved for other formats, which
would only find false magics in ciphertext). Decryption is not implemented here: see the report for what it
would need.

Malformed instances: a header length that runs past the file, a MessagePack structure that does not match, or a
truncated header makes the probe return no match (the bytes are then treated like any other unknown data). An
entry size total that runs past the file end is reported as truncated, and the payload bytes are capped at the
file end. Older DSM .pat files are plain tar archives and are handled by the tar handler.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at

TAIL_MAGIC = b"\xad\xbe\xef"
MAX_HEADER = 16 << 20  # a header larger than this is not a Synology header
MIN_HEADER = 32
MAX_DEPTH = 8
MAX_ITEMS = 200_000  # MessagePack items the header may hold (a hostile count cannot drive a long loop)
MAX_REPORT_ENTRIES = 4096


class _Bad(Exception):
    pass


class _Reader:
    """A bounded MessagePack reader over one header buffer. Every length is checked against the buffer."""

    def __init__(self, buf: bytes):
        self.buf = buf
        self.pos = 0
        self.items = 0

    def _take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.buf):
            raise _Bad("length runs past the header")
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out

    def _byte(self) -> int:
        return self._take(1)[0]

    def value(self, depth: int = 0):
        if depth > MAX_DEPTH:
            raise _Bad("nesting too deep")
        self.items += 1
        if self.items > MAX_ITEMS:
            raise _Bad("too many items")
        t = self._byte()
        if t <= 0x7F:
            return t
        if 0xE0 <= t:
            return t - 256
        if 0x80 <= t <= 0x8F:
            return self._map(t & 0x0F, depth)
        if 0x90 <= t <= 0x9F:
            return self._array(t & 0x0F, depth)
        if 0xA0 <= t <= 0xBF:
            return self._take(t & 0x1F)
        if t == 0xC0:
            return None
        if t == 0xC2:
            return False
        if t == 0xC3:
            return True
        if t == 0xC4:
            return self._take(self._byte())
        if t == 0xC5:
            return self._take(struct.unpack(">H", self._take(2))[0])
        if t == 0xC6:
            return self._take(struct.unpack(">I", self._take(4))[0])
        if t == 0xCC:
            return self._byte()
        if t == 0xCD:
            return struct.unpack(">H", self._take(2))[0]
        if t == 0xCE:
            return struct.unpack(">I", self._take(4))[0]
        if t == 0xCF:
            return struct.unpack(">Q", self._take(8))[0]
        if t == 0xD0:
            return struct.unpack(">b", self._take(1))[0]
        if t == 0xD1:
            return struct.unpack(">h", self._take(2))[0]
        if t == 0xD2:
            return struct.unpack(">i", self._take(4))[0]
        if t == 0xD3:
            return struct.unpack(">q", self._take(8))[0]
        if t == 0xD9:
            return self._take(self._byte())
        if t == 0xDA:
            return self._take(struct.unpack(">H", self._take(2))[0])
        if t == 0xDB:
            return self._take(struct.unpack(">I", self._take(4))[0])
        if t == 0xDC:
            return self._array(struct.unpack(">H", self._take(2))[0], depth)
        if t == 0xDD:
            return self._array(struct.unpack(">I", self._take(4))[0], depth)
        if t == 0xDE:
            return self._map(struct.unpack(">H", self._take(2))[0], depth)
        if t == 0xDF:
            return self._map(struct.unpack(">I", self._take(4))[0], depth)
        raise _Bad(f"unsupported MessagePack type {t:#x}")

    def _array(self, n: int, depth: int) -> list:
        if n > len(self.buf) - self.pos:  # every element takes at least one byte
            raise _Bad("array longer than the header")
        return [self.value(depth + 1) for _ in range(n)]

    def _map(self, n: int, depth: int) -> dict:
        if 2 * n > len(self.buf) - self.pos:
            raise _Bad("map longer than the header")
        out = {}
        for _ in range(n):
            k = self.value(depth + 1)
            out[k if isinstance(k, (int, str, bytes)) else repr(k)] = self.value(depth + 1)
        return out


def parse_header(head: bytes) -> dict | None:
    """The parsed Synology header in ``head`` (the bytes from the file start, at least 8 + H), or None.

    Returns ``{"header_len", "digest_len", "entries": [(size, digest_len), ...], "payload_bytes"}``."""
    if len(head) < 8 or head[1:4] != TAIL_MAGIC:
        return None
    hlen = struct.unpack_from("<I", head, 4)[0]
    if not MIN_HEADER <= hlen <= MAX_HEADER or 8 + hlen > len(head):
        return None
    body = head[8:8 + hlen]
    reader = _Reader(body)
    try:
        top = reader.value()
    except (_Bad, struct.error, IndexError):
        return None
    if not isinstance(top, list) or len(top) < 2:
        return None
    digest = top[0]
    if not isinstance(digest, bytes) or len(digest) != 32:
        return None
    pairs = top[1]
    if not isinstance(pairs, list) or not pairs:
        return None
    entries = []
    for item in pairs:
        if not (isinstance(item, list) and len(item) == 2 and isinstance(item[0], int) and not isinstance(item[0], bool)
                and item[0] >= 0 and isinstance(item[1], bytes) and len(item[1]) in (16, 20, 32, 48, 64)):
            return None
        entries.append((item[0], len(item[1])))
    if reader.pos > hlen:
        return None
    return {"header_len": hlen, "digest_len": len(digest), "entries": entries,
            "payload_bytes": sum(s for s, _ in entries)}


def _read_header(f, offset: int, avail: int) -> dict | None:
    """Reads the 8-byte prefix, then exactly the header it announces (bounded by MAX_HEADER and the data), and
    parses it. Nothing beyond the header is read here."""
    pre = read_at(f, offset, 8)
    if len(pre) < 8 or pre[1:4] != TAIL_MAGIC:
        return None
    hlen = struct.unpack_from("<I", pre, 4)[0]
    if not MIN_HEADER <= hlen <= MAX_HEADER or 8 + hlen > avail:
        return None
    return parse_header(read_at(f, offset, 8 + hlen))


class SynologyPat(Handler):
    name = "synology-pat"
    fmt = "synology-pat"
    magics = [(1, TAIL_MAGIC)]
    is_filesystem = False
    isolate = True
    carvable = False  # a 3-byte tail is not a magic to search for; the structure is checked at offset 0 only
    priority = 60

    def probe(self, f, offset, size):
        avail = size - offset
        if avail < 8 + MIN_HEADER:
            return None
        info = _read_header(f, offset, avail)
        if info is None:
            return None
        # the match covers the rest of the file: the payload, and the bytes after it (64 bytes in every sample seen,
        # consistent with a trailing signature; not verified), so that no part of the ciphertext is carved
        return self.match(offset, avail, header_len=info["header_len"], entries=len(info["entries"]))

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        with open(src, "rb") as f:
            f.seek(0, 2)
            avail = (f.tell() - offset) if length is None else length
            info = _read_header(f, offset, avail)
            if info is None:
                raise NotThisFormat("not a Synology .pat header")
            head = read_at(f, offset, 8 + info["header_len"])
        hlen = info["header_len"]
        payload_start = 8 + hlen
        declared = info["payload_bytes"]
        present = avail - payload_start
        if present < declared:
            ctx.warn(f"synology .pat payload truncated: {declared} bytes declared, {max(present, 0)} present")
        # the header is an entry of kind "other": a stored copy would start with the magic and be probed again
        ctx.add_other("pat-header.msgpack", "synology-pat-header")
        sizes = [s for s, _ in info["entries"]]
        ctx.meta.update({
            "container": "synology-pat",
            "signed": True,
            "payload": "encrypted",
            "header_bytes": payload_start,
            "payload_offset": payload_start,
            "payload_bytes_declared": declared,
            "trailing_bytes": max(0, present - declared),
            "entries": len(sizes),
            "entry_sizes": sizes[:MAX_REPORT_ENTRIES],
            "entry_names": "not present in the clear in this header layout",
        })
        ctx.warn(f"Synology signed package (.pat): payload is encrypted; {len(sizes)} entries "
                 f"({declared} bytes) not decoded; header read as facts only")
        ctx.consumed = avail


HANDLERS = [SynologyPat]
