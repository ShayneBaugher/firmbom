"""LZMA-alone (".lzma", 13-byte header) decoding with a dictionary the output can use.

The header names the dictionary (up to 4 GiB) and liblzma reserves all of it before the first byte is decoded, so a
200-byte hostile stream can make a reader hold gigabytes (found by ``bench.fuzzall`` in the cbfs-payload reader, as
earlier in the squashfs reader). No match can reach further back than the output written, so a dictionary of one
byte more than the largest output the caller accepts gives byte-identical results; the header is rewritten to
that. Format: the LZMA SDK's DOC/lzma-specification.txt (https://www.7-zip.org/sdk.html), header section.
"""

from __future__ import annotations

import lzma
import struct

from . import CodecError, OutputLimit

HEADER = 13
MIN_DICT = 4096
MAX_DICT = 64 << 20


def bounded_dict(declared: int, max_out: int) -> int:
    """The dictionary to allocate: the declared size, no more than ``max_out`` rounded up to 4 KiB, at most 64 MiB."""
    use = max(MIN_DICT, -(-max(max_out, 1) // MIN_DICT) * MIN_DICT)
    return min(max(declared, MIN_DICT), use, MAX_DICT)


def decompress(data: bytes, max_out: int) -> bytes:
    """Decode an LZMA-alone stream to at most ``max_out`` bytes (``CodecError`` on damage, ``OutputLimit`` past it)."""
    if len(data) < HEADER:
        raise CodecError("lzma: stream shorter than its header")
    declared = struct.unpack_from("<I", data, 1)[0]
    head = data[:1] + struct.pack("<I", bounded_dict(declared, max_out)) + data[5:HEADER]
    d = lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=MAX_DICT + (16 << 20))
    try:
        out = d.decompress(head + data[HEADER:], max_out + 1)
    except lzma.LZMAError as ex:
        raise CodecError(f"lzma: {ex}") from None
    if len(out) > max_out:
        raise OutputLimit(f"lzma: output would pass {max_out} bytes")
    return out
