"""A zip archive appended to an ELF executable (self-extracting installers, zipapp-style launchers with a native stub).

The ELF's own extent is the end of its last segment or section and of its section-header table; the archive is what
follows. It is found from the end: the end-of-central-directory record, whose central directory size and offset give
the start of the archive (offsets in the directory count from there, which is how Info-ZIP's ``zip -A`` and plain
``cat stub archive`` differ: both are handled), and a local-file-header signature must sit at that start. The archive
becomes the file ``payload.zip`` and is opened like any zip; the executable stays a leaf.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

TAIL = 22 + 65535


def elf_extent(f) -> int | None:
    h = read_at(f, 0, 64)
    if len(h) < 52 or h[:4] != b"\x7fELF" or h[4] not in (1, 2) or h[5] not in (1, 2):
        return None
    e = "<" if h[5] == 1 else ">"
    if len(h) < (52 if h[4] == 1 else 64):  # a cut header: the fields below would be read past the end
        return None
    if h[4] == 1:
        shoff, phoff = struct.unpack_from(e + "II", h, 32)[0], struct.unpack_from(e + "I", h, 28)[0]
        phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", h, 42)
        ph_fmt, ph_off_idx = e + "IIIIIIII", (1, 4)
    else:
        phoff, shoff = struct.unpack_from(e + "QQ", h, 32)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", h, 54)
        ph_fmt, ph_off_idx = e + "IIQQQQQQ", (2, 5)
    end = 0
    if shoff and shnum:
        end = shoff + shentsize * shnum
    if phoff and phnum and struct.calcsize(ph_fmt) <= phentsize < 256 and phnum < 1024:
        raw = read_at(f, phoff, phentsize * phnum)
        for i in range(min(phnum, len(raw) // phentsize)):
            ph = struct.unpack_from(ph_fmt, raw, i * phentsize)
            end = max(end, ph[ph_off_idx[0]] + ph[ph_off_idx[1]])
    return end or None


def zip_start(f, size: int) -> int | None:
    """Start of the zip archive that ends the file, or None."""
    n = min(size, TAIL)
    tail = read_at(f, size - n, n)
    i = tail.rfind(b"PK\x05\x06")
    while i != -1:
        if i + 22 <= len(tail):
            cd_size, cd_off, clen = struct.unpack_from("<IIH", tail, i + 12)
            eocd = size - n + i
            if eocd + 22 + clen == size and cd_off != 0xFFFFFFFF:
                start = eocd - cd_size - cd_off
                if start > 0 and read_at(f, start, 4) == b"PK\x03\x04":
                    return start
                # offsets that already count the stub (zip -A): the directory starts at cd_off
                if cd_off + cd_size == eocd and read_at(f, 0, 4) != b"PK\x03\x04":
                    first = read_at(f, cd_off, 4)
                    if first == b"PK\x01\x02":
                        lo = struct.unpack_from("<I", read_at(f, cd_off, 46), 42)[0]
                        if read_at(f, lo, 4) == b"PK\x03\x04":
                            return lo
        i = tail.rfind(b"PK\x05\x06", 0, i)
    return None


class ElfAppendedZip(Handler):
    name = "elf-appended-zip"
    magics = []
    is_filesystem = False
    carvable = False
    appended = True
    priority = 25

    def probe(self, f, offset, size):
        ext = elf_extent(f)
        if ext is None or size - ext < 64:
            return None
        start = zip_start(f, size)
        if start is None or start < ext - 16:
            return None
        return self.match(0, None, payload_offset=start)

    def extract(self, src, offset, length, ctx, m):
        start = m.info.get("payload_offset")
        if not start:
            raise NotThisFormat("no payload")
        with open(src, "rb") as f:
            f.seek(start)
            ctx.add_file("payload.zip", f, length=None)
        ctx.meta["sfx_payload"] = "zip"
        ctx.meta["sfx_stub_bytes"] = start


HANDLERS = [ElfAppendedZip]
