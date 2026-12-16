"""Windows Embedded Compact / Windows CE ROM images (``nk.bin``, ``xip.bin``) in B000FF record format.

File: "B000FF\\n", u32 image start (virtual address), u32 image length, then records {u32 address, u32
length, u32 checksum (byte sum), data[length]}; a record with address 0 ends the file (its length field is
the launch address). Records are laid out into the ROM image they describe.

Inside the ROM, "ECEC" at +0x40 is followed by the virtual address of the ROMHDR (84 bytes; nummods at +16,
numfiles at +48, usCPUType at +68), which is followed by ``nummods`` TOC entries {u32 attributes, u64 time,
u32 size, u32 name pointer, u32 e32 offset, u32 o32 offset, u32 load offset} and ``numfiles`` FILES
entries {u32 attributes, u64 time, u32 real size, u32 compressed size, u32 name pointer, u32 load offset}.
A module is its e32 header (object count in the first u16) and o32 section records {u32 vsize, u32 rva,
u32 psize, u32 data pointer, u32 real address, u32 flags}; sections flagged 0x2000 are compressed with the
CE ROM compressor and are left out. Each module is emitted as the concatenation of its stored sections,
each file as its bytes when it is stored uncompressed. Without a ROMHDR the laid-out ROM is emitted whole.
"""

from __future__ import annotations

import struct

from ..base import Handler, NotThisFormat, read_at

SYNC = b"B000FF\n"
MAX_IMAGE = 1 << 30
MAX_RECORDS = 1 << 20
SCN_COMPRESSED = 0x2000
CPU = {0x14C: "x86", 0x1C0: "ARM", 0x1C2: "Thumb", 0x1C4: "ARMv7", 0x166: "MIPS", 0x1A2: "SH3", 0x1A6: "SH4"}


def records(f, offset: int, end: int, verify: int = 1):
    """(image start, image length, [(address, file position, length)], total length) or None."""
    hdr = read_at(f, offset, 15)
    if len(hdr) < 15 or hdr[:7] != SYNC:
        return None
    start, ilen = struct.unpack_from("<II", hdr, 7)
    if not 0 < ilen <= MAX_IMAGE or start + ilen > 1 << 32:
        return None
    pos = offset + 15
    out = []
    for _ in range(MAX_RECORDS):
        r = read_at(f, pos, 12)
        if len(r) < 12:
            return None
        addr, ln, chk = struct.unpack("<III", r)
        if addr == 0 and chk == 0:
            return (start, ilen, out, pos + 12 - offset) if out else None
        if not start <= addr or addr + ln > start + ilen or pos + 12 + ln > end:
            return None
        if len(out) < verify:
            if sum(read_at(f, pos + 12, ln)) & 0xFFFFFFFF != chk:
                return None
        out.append((addr, pos + 12, ln))
        pos += 12 + ln
    return None


def _cstr(rom: bytes, at: int) -> str | None:
    if not 0 <= at < len(rom):
        return None
    raw = rom[at:at + 256].split(b"\0", 1)[0]
    if not raw or not all(0x20 <= c < 0x7F for c in raw) or "/" in raw.decode("ascii"):
        return None
    return raw.decode("ascii").replace("\\", "_")


def rom_contents(rom: bytes, base: int):
    """(cpu, [(name, data, meta)]) from the ROMHDR, or None when the ROM has none."""
    if rom[0x40:0x44] != b"ECEC":
        return None
    hdr_at = struct.unpack_from("<I", rom, 0x44)[0] - base
    if not 0 <= hdr_at <= len(rom) - 84:
        return None
    nummods, numfiles = struct.unpack_from("<I", rom, hdr_at + 16)[0], struct.unpack_from("<I", rom, hdr_at + 48)[0]
    cpu = struct.unpack_from("<H", rom, hdr_at + 68)[0]
    toc = hdr_at + 84
    if nummods > 10000 or numfiles > 100000 or toc + 32 * nummods + 28 * numfiles > len(rom):
        return None
    items = []
    for i in range(nummods):
        _attr, _t, size, name_p, e32, o32, _load = struct.unpack_from("<IQIIIII", rom, toc + 32 * i)
        name = _cstr(rom, name_p - base)
        if name is None:
            return None
        e = e32 - base
        objs = struct.unpack_from("<H", rom, e)[0] if 0 <= e < len(rom) - 2 else 0
        parts, compressed = [], 0
        for k in range(min(objs, 96)):
            o = o32 - base + 24 * k
            if not 0 <= o <= len(rom) - 24:
                break
            _vs, _rva, psize, dptr, _real, flags = struct.unpack_from("<6I", rom, o)
            d = dptr - base
            if flags & SCN_COMPRESSED:
                compressed += 1
            elif psize and 0 <= d and d + psize <= len(rom):
                parts.append(rom[d:d + psize])
        items.append((name, b"".join(parts), {"wince_module": True, "wince_module_size": size,
                                              "wince_sections": objs, "wince_compressed_sections": compressed}))
    ft = toc + 32 * nummods
    for i in range(numfiles):
        _attr, _t, real, comp, name_p, load = struct.unpack_from("<IQIIII", rom, ft + 28 * i)
        name = _cstr(rom, name_p - base)
        if name is None:
            return None
        d = load - base
        stored = real == comp and 0 <= d and d + real <= len(rom)
        items.append((name, rom[d:d + real] if stored else b"",
                      {"wince_file": True, "wince_compressed": not stored, "wince_size": real}))
    return CPU.get(cpu, f"{cpu:#x}"), items


class WinCeB000FF(Handler):
    name = "wince-b000ff"
    magics = [(0, SYNC)]
    priority = 60

    def probe(self, f, offset, size):
        r = records(f, offset, size)
        if r is None:
            return None
        return self.match(offset, r[3], image_start=f"{r[0]:#x}", records=len(r[2]))

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            r = records(f, offset, offset + length if length is not None else 1 << 62, verify=MAX_RECORDS)
            if r is None:
                raise NotThisFormat("B000FF image")
            start, ilen, recs, _ = r
            ctx.budget.check("output", ilen)  # the image is built in memory: a 16 KB file claimed 1 GiB
            rom = bytearray(ilen)
            for addr, pos, ln in recs:
                rom[addr - start:addr - start + ln] = read_at(f, pos, ln)
        rom = bytes(rom)
        ctx.meta["wince_image_start"] = f"{start:#x}"
        found = rom_contents(rom, start)
        if found is None:
            ctx.add_file("rom.bin", rom)
            return
        cpu, items = found
        ctx.meta["wince_cpu"] = cpu
        seen: set[str] = set()
        for name, data, meta in items:
            if name.lower() in seen:
                continue
            seen.add(name.lower())
            ctx.add_file(name, data, meta=meta)


HANDLERS = [WinCeB000FF]
