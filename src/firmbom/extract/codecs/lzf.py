"""LZF decoder (Marc Lehmann's liblzf, http://oldhome.schmorp.de/marc/liblzf.html; lzf_d.c describes the stream).

A control byte below 32 starts a literal run of ``ctrl + 1`` bytes. Otherwise the top three bits are the match length - 2
(7 means an extra length byte follows) and the low five bits plus the next byte are the distance - 1; a match copies
``length + 2`` bytes. The stream has no header (the ``lzf`` tool's ``ZV`` block framing is separate: see
``decode_blocks``).
"""

from __future__ import annotations

from . import CodecError, OutputLimit, copy_match


def decompress(data: bytes, max_out: int) -> bytes:
    n = len(data)
    out = bytearray()
    ip = 0
    while ip < n:
        ctrl = data[ip]
        ip += 1
        if ctrl < 32:
            run = ctrl + 1
            if ip + run > n:
                raise CodecError("lzf: literal run past the end of the data")
            if len(out) + run > max_out:
                raise OutputLimit(f"output would pass {max_out} bytes")
            out += data[ip:ip + run]
            ip += run
            continue
        length = ctrl >> 5
        if length == 7:
            if ip >= n:
                raise CodecError("lzf: truncated length")
            length += data[ip]
            ip += 1
        if ip >= n:
            raise CodecError("lzf: truncated distance")
        dist = ((ctrl & 0x1F) << 8) + data[ip] + 1
        ip += 1
        copy_match(out, dist, length + 2, max_out)
    return bytes(out)


def decode_blocks(data: bytes, max_out: int) -> bytes:
    """The ``lzf`` command-line tool's file format: blocks ``ZV\\0 <u16 clen> <u16 ulen>`` (compressed) or
    ``ZV\\1 <u16 len>`` (stored), big endian."""
    out = bytearray()
    pos = 0
    while pos < len(data):
        if data[pos:pos + 2] != b"ZV" or pos + 5 > len(data):
            raise CodecError("lzf: bad block header")
        kind = data[pos + 2]
        if kind == 0:
            if pos + 7 > len(data):
                raise CodecError("lzf: truncated block header")
            clen = (data[pos + 3] << 8) | data[pos + 4]
            ulen = (data[pos + 5] << 8) | data[pos + 6]
            body = data[pos + 7:pos + 7 + clen]
            if len(body) != clen:
                raise CodecError("lzf: truncated block")
            part = decompress(body, max_out - len(out))
            if len(part) != ulen:
                raise CodecError("lzf: block length differs from its header")
            pos += 7 + clen
        elif kind == 1:
            ulen = (data[pos + 3] << 8) | data[pos + 4]
            part = data[pos + 5:pos + 5 + ulen]
            if len(part) != ulen:
                raise CodecError("lzf: truncated stored block")
            pos += 5 + ulen
        else:
            raise CodecError("lzf: unknown block type")
        if len(out) + len(part) > max_out:
            raise OutputLimit(f"output would pass {max_out} bytes")
        out += part
    return bytes(out)
