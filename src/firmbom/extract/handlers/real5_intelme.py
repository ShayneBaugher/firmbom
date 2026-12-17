"""Intel Management Engine / Converged Security Engine firmware (ME region of x86 SPI flash, Intel ME update
capsules; Intel platforms in cars run it too): the Flash Partition Table and the code partition directories.

Layout as documented by the public tools that read it, me_cleaner (https://github.com/corna/me_cleaner) and MEAnalyzer
(https://github.com/platomav/MEAnalyzer); Intel publishes no specification:

* Flash Partition Table: at offset 0x10 of the ME region, ``$FPT``, u32 partition count, u8 header version (0x20 or
  0x21), u8 entry version, u8 header length (0x20), u8 checksum, then from 0x20 one 32-byte entry per partition
  {char name[4], u32 owner, u32 offset, u32 length, u32 reserved[3], u32 flags}; offsets are from the region start.
  A system-firmware capsule may carry the region behind a 16-byte ``MSS1`` header.
* Code partition directory: ``$CPD``, u32 entry count, u8 header version (1 or 2), u8 entry version (1), u8 header
  length (0x10, or 0x14 with a CRC-32 in version 2), u8 checksum, char name[4]; then 24-byte entries
  {char name[12], u32 offset (bits 0-24) and flags (bit 25: Huffman), u32 length, u32 reserved}, offsets from the
  directory start. ``<name>.man`` is the signed manifest (``$MN2``; the firmware version sits in it).

A Huffman module's length is its decompressed size and the Huffman tables are Intel's own and not public: the stored
bytes (up to the next module) are kept as ``<name>.huff``, closed. Signatures are not verified.
"""

from __future__ import annotations

import io
import struct

from ..base import ExtractContext, Handler, NotThisFormat, Window, read_at

FPT_MARK = b"$FPT"
CPD_MARK = b"$CPD"
MSS1 = b"MSS1\x10\x00\x00\x00"
FPT_ENTRY = 32
CPD_ENTRY = 24
MAX_FPT = 128
MAX_CPD = 2048
HUFFMAN = 1 << 25
OFFSET_MASK = HUFFMAN - 1


def _name(raw: bytes) -> str | None:
    """A partition or module name: printable ASCII, padded with NULs, safe as a file name."""
    s = raw.rstrip(b"\x00")
    if not s or any(not (0x21 <= c <= 0x7E) or c in b"/\\" for c in s) or s in (b".", b".."):
        return None
    return s.decode("ascii")


def _fpt(f, offset: int, end: int):
    """(region base, [(name, start, length)] in image offsets, image end) or None."""
    head = read_at(f, offset, 0x40)
    if len(head) < 0x40:
        return None
    if head[0x10:0x14] == FPT_MARK:
        base = offset
    elif head.startswith(MSS1) and head[0x20:0x24] == FPT_MARK:
        base = offset + 0x10
    else:
        return None
    hdr = read_at(f, base + 0x10, 0x20)
    count, hver, _ever, hlen = struct.unpack_from("<IBBB", hdr, 4)
    if not 1 <= count <= MAX_FPT or hver not in (0x20, 0x21) or hlen != 0x20:
        return None
    table = read_at(f, base + 0x30, count * FPT_ENTRY)
    if len(table) < count * FPT_ENTRY:
        return None
    parts = []
    for i in range(count):
        e = table[i * FPT_ENTRY:(i + 1) * FPT_ENTRY]
        name = _name(e[:4])
        if name is None:
            return None
        start, length = struct.unpack_from("<II", e, 8)
        if start in (0, 0xFFFFFFFF) or not length or length == 0xFFFFFFFF:
            continue  # a partition that is listed but has no bytes in this image
        parts.append((name, base + start, length))
    if not parts or any(s < base + 0x30 for _n, s, _l in parts):
        return None
    if not any(s + n <= end for _n, s, n in parts):
        return None
    return base, parts, min(end, max(s + n for _n, s, n in parts))


def _cpd(f, offset: int, end: int):
    """(header version, partition name, [(name, start, stored length, huffman, declared length)], end) or None."""
    head = read_at(f, offset, 0x14)
    if len(head) < 0x14 or head[:4] != CPD_MARK:
        return None
    count, hver, ever, hlen = struct.unpack_from("<IBBB", head, 4)
    if not 1 <= count <= MAX_CPD or ever != 1 or (hver, hlen) not in ((1, 0x10), (2, 0x14)):
        return None
    part = _name(head[12:16])
    table = read_at(f, offset + hlen, count * CPD_ENTRY)
    if part is None or len(table) < count * CPD_ENTRY:
        return None
    raw = []
    for i in range(count):
        e = table[i * CPD_ENTRY:(i + 1) * CPD_ENTRY]
        name = _name(e[:12])
        if name is None:
            return None
        flags, length = struct.unpack_from("<II", e, 12)
        raw.append((name, flags & OFFSET_MASK, length, bool(flags & HUFFMAN)))
    data_start = hlen + count * CPD_ENTRY
    present = [(n, o, ln, h) for n, o, ln, h in raw if ln]
    if not present or any(o < data_start or o >= end - offset for _n, o, _l, _h in present):
        return None
    starts = sorted({o for _n, o, _l, _h in present})
    mods, last = [], data_start
    for name, o, ln, huff in present:
        if huff:  # the stored size is the distance to the next module
            nxt = next((s for s in starts if s > o), end - offset)
            stored = min(nxt - o, end - offset - o)
        else:
            stored = ln
            if o + ln > end - offset:
                return None
        mods.append((name, offset + o, stored, huff, ln))
        last = max(last, o + stored)
    return hver, part, mods, offset + last


def _manifest_version(data: bytes) -> str | None:
    """major.minor.hotfix.build of an ``$MN2`` manifest."""
    if len(data) < 0x2C or data[0x1C:0x20] != b"$MN2":
        return None
    return "%d.%d.%d.%d" % struct.unpack_from("<4H", data, 0x24)


class IntelFpt(Handler):
    name = "intel-fpt"
    fmt = "intel-fpt"
    magics = [(0x10, FPT_MARK), (0, MSS1)]
    priority = 45

    def probe(self, f, offset, size):
        got = _fpt(f, offset, size)
        if got is None:
            return None
        return self.match(offset, got[2] - offset, partitions=len(got[1]))

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            got = _fpt(f, offset, end)
            if got is None:
                raise NotThisFormat("not an Intel flash partition table")
            _base, parts, image_end = got
            ctx.meta.update(partitions=len(parts))
            seen: dict[str, int] = {}
            for name, start, size in parts:
                ctx.check()
                n = seen.get(name, 0)
                seen[name] = n + 1
                label = f"{name}.bin" if not n else f"{name}~{n + 1}.bin"
                if start + size > end:
                    ctx.warn(f"intel-fpt: partition {name} runs past the image; what is there is kept")
                    size = max(0, end - start)
                if size:
                    ctx.add_file(label, io.BufferedReader(Window(f, start, size), 1 << 16))
            ctx.consumed = image_end - offset


class IntelCpd(Handler):
    name = "intel-cpd"
    fmt = "intel-cpd"
    magics = [(0, CPD_MARK)]
    priority = 45

    def probe(self, f, offset, size):
        got = _cpd(f, offset, size)
        if got is None:
            return None
        return self.match(offset, got[3] - offset, partition=got[1], modules=len(got[2]))

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            got = _cpd(f, offset, end)
            if got is None:
                raise NotThisFormat("not an Intel code partition directory")
            _hver, part, mods, dir_end = got
            huffman = 0
            seen: dict[str, int] = {}
            for name, start, size, huff, declared in mods:
                ctx.check()
                n = seen.get(name, 0)
                seen[name] = n + 1
                label = name if not n else f"{name}~{n + 1}"
                meta = None
                if huff:
                    huffman += 1
                    label += ".huff"
                    meta = {"compression": "intel-huffman (tables not public)", "decompressed_size": declared}
                elif name.endswith(".man"):
                    version = _manifest_version(read_at(f, start, min(size, 0x40)))
                    if version:
                        ctx.meta["firmware_version"] = version
                ctx.add_file(label, io.BufferedReader(Window(f, start, size), 1 << 16), meta=meta)
            ctx.meta.update(partition=part, modules=len(mods), huffman_modules=huffman)
            ctx.consumed = dir_end - offset


HANDLERS = [IntelFpt, IntelCpd]
