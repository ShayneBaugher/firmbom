"""Dalvik executables embedded in another file: a ``.vdex`` (Android 8+ verified/optimised app) holds its dex
files back to back after a small header. Carving finds each ``dex\\n035``-``041`` header that validates (header
size, endian tag, a file size that fits and the Adler-32 checksum over the rest of the file) and cuts it out as a
file of its own, which the Java-package detector then reads like any ``classes.dex``.

Never recognised at offset 0: a plain ``.dex`` is already a leaf format. Compact dex (``cdex``) is not handled."""

from __future__ import annotations

import struct
import zlib

from ..base import Handler, NotThisFormat, read_at

VERSIONS = (b"035", b"036", b"037", b"038", b"039", b"040", b"041")
HEADER = 0x70
ENDIAN = 0x12345678
MAX_DEX = 256 << 20


class DexEmbedded(Handler):
    name = "dex-embedded"
    fmt = "dex"
    magics = [(0, b"dex\n" + v + b"\x00") for v in VERSIONS]
    priority = 40

    def probe(self, f, offset, size):
        if offset == 0:
            return None
        hdr = read_at(f, offset, HEADER)
        if len(hdr) < HEADER:
            return None
        checksum, = struct.unpack_from("<I", hdr, 8)
        file_size, header_size, endian = struct.unpack_from("<III", hdr, 32)
        if header_size != HEADER or endian != ENDIAN or not HEADER < file_size <= min(MAX_DEX, size - offset):
            return None
        adler = 1
        f.seek(offset + 12)
        left = file_size - 12
        while left > 0:
            chunk = f.read(min(left, 1 << 20))
            if not chunk:
                return None
            adler = zlib.adler32(chunk, adler)
            left -= len(chunk)
        if adler != checksum:
            return None
        return self.match(offset, file_size)

    def extract(self, src, offset, length, ctx, m):
        raise NotThisFormat("embedded dex files are carved as plain regions")


HANDLERS = [DexEmbedded]
