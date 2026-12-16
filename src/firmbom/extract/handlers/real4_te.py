"""UEFI Terse Executable (TE) images, the PE variant of PEI-phase modules in UEFI firmware volumes.

Layout: UEFI Platform Initialization Specification, volume 1, "Terse Executable (TE) Image Format"
(https://uefi.org/specifications), and the EDK2 reference ``EFI_TE_IMAGE_HEADER`` / ``PeCoffLoaderGetImageInfo`` /
``PeCoffLoaderRelocateImage`` (``MdePkg/Include/Pi/PiFirmwareFile.h``, ``BasePeCoffLib``): a 40-byte header
{u16 'VZ', u16 machine, u8 sections, u8 subsystem, u16 StrippedSize, u32 entry point, u32 base of code, u64 image base,
2 data directories (base relocations, debug) as {u32 rva, u32 size}}, then the section table of the original PE, then
the section data. ``StrippedSize`` is how many bytes of the original headers were removed and every
``PointerToRawData`` still names the original file offset, so the data of a section is at ``PointerToRawData -
StrippedSize`` plus a bias of 0 or 40 in the TE file (the PI specification says 40, as EDK2's loader reads it; an
aarch64 GCC build was seen with 0; ``_data_bias`` picks the one the layout allows, round 5). RVAs are unchanged.

A TE is not a PE, so a PE reader sees data. This handler rebuilds a PE (a DOS header, 'PE\\0\\0', the COFF header, an
optional header with the fields the TE keeps, the section table at its original offset, the section data at its
original offsets) and emits it as ``image.efi``, which the PE analysis then reads. Fields a TE does not keep (checksum,
sizes of code/data, stack and heap, section alignment) are not invented beyond what a reader needs: file alignment 1,
section alignment 1, SizeOfImage covering the sections.

Closed by design: nothing about the original headers beyond these (DOS stub, rich header, timestamp, the other data
directories) is recoverable, because the TE format drops it.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, NotThisFormat, read_at

TE_MAGIC = b"VZ"
TE_HEADER = 40
SECTION = 40
MACHINES = {0x14C: "i386", 0x1C2: "thumb", 0x1C4: "armnt", 0x8664: "x64", 0xAA64: "aarch64", 0x5064: "riscv64",
            0x6264: "loongarch64", 0xEBC: "ebc", 0x200: "ia64"}
PE32PLUS = {0x8664, 0xAA64, 0x5064, 0x6264, 0x200}
SUBSYSTEMS = {10: "efi-application", 11: "efi-boot-service-driver", 12: "efi-runtime-driver", 13: "efi-rom"}
MAX_IMAGE = 1 << 28


def _data_bias(secs: list, stripped: int, nsec: int, length: int) -> int | None:
    """Where a section's data sits in the TE: ``PointerToRawData - StrippedSize + bias``. The PI specification puts it
    ``TE_HEADER`` bytes later than StrippedSize states (data at ``ptr - (StrippedSize - 40)``, as EDK2's loader reads
    it); modules built by other tool chains were seen with the data at ``ptr - StrippedSize``. Neither is taken on
    faith: the one whose data lies after the section table and ends inside the image is used, and when both do, the
    one that ends exactly at the image's end (a TE ends with its last section)."""
    table_end = TE_HEADER + nsec * SECTION
    raw = [s for s in secs if s[3]]
    fits = []
    for bias in (0, TE_HEADER):
        starts = [s[4] - stripped + bias for s in raw]
        if all(st >= table_end and st + s[3] <= length for st, s in zip(starts, raw)):
            fits.append((bias, max(st + s[3] for st, s in zip(starts, raw))))
    if not fits:
        return None
    for bias, last in fits:
        if last == length:
            return bias
    return fits[0][0]


def _parse(f, offset: int, end: int):
    """(header fields, [(name, vsize, rva, rawsize, ptr, flags)], data offset delta) or None."""
    hdr = read_at(f, offset, TE_HEADER)
    if len(hdr) < TE_HEADER or hdr[:2] != TE_MAGIC:
        return None
    machine, nsec, subsys, stripped, entry, base_code, image_base, reloc_rva, reloc_size, dbg_rva, dbg_size = \
        struct.unpack_from("<HBBHIIQIIII", hdr, 2)
    if machine not in MACHINES or not 1 <= nsec <= 96 or subsys not in SUBSYSTEMS:
        return None
    if stripped < 0x20:  # a PE needs at least the COFF header and a signature before the section table
        return None
    table = read_at(f, offset + TE_HEADER, nsec * SECTION)
    if len(table) < nsec * SECTION:
        return None
    secs = []
    prev_rva = -1
    covered = 0
    for i in range(nsec):
        name, vsize, rva, rawsize, ptr = struct.unpack_from("<8sIIII", table, i * SECTION)[:5]
        flags = struct.unpack_from("<I", table, i * SECTION + 36)[0]
        if any(c and not 0x20 <= c < 0x7F for c in name):
            return None
        if rva <= prev_rva or vsize > MAX_IMAGE or rawsize > MAX_IMAGE or rva + vsize > MAX_IMAGE:
            return None
        prev_rva = rva
        if rawsize:
            covered += rawsize
        secs.append((name, vsize, rva, rawsize, ptr, flags))
    if not covered:
        return None
    bias = _data_bias(secs, stripped, nsec, end - offset)
    if bias is None:
        return None
    if not any(s[2] <= entry < s[2] + max(s[1], s[3]) for s in secs) and entry:
        return None
    fields = {"machine": machine, "subsystem": subsys, "stripped": stripped, "bias": bias, "entry": entry,
              "base_code": base_code,
              "image_base": image_base, "reloc": (reloc_rva, reloc_size), "debug": (dbg_rva, dbg_size)}
    return fields, secs


def rebuild_pe(f, offset: int, fields: dict, secs: list) -> bytes:
    """The PE image a TE image was stripped from, as far as the TE keeps it."""
    machine = fields["machine"]
    plus = machine in PE32PLUS
    stripped = fields["stripped"]
    table_off = TE_HEADER + stripped            # original section table offset
    fixed = 112 if plus else 96
    lowest = min((s[4] for s in secs if s[3]), default=0)
    if table_off + len(secs) * SECTION > lowest:
        # StrippedSize does not locate the original table in this module (the table cannot run into its own data): the
        # optional header gets its usual size, 16 data directories, and the table follows it
        table_off = 0x58 + fixed + 16 * 8
    opt_size = table_off - 0x58                 # the optional header runs from 0x58 to the section table
    if opt_size < fixed:
        raise NotThisFormat("TE stripped size leaves no room for the optional header")
    ndirs = min(16, (opt_size - fixed) // 8)
    nsec = len(secs)
    size_of_image = max(max(s[2] + max(s[1], s[3]) for s in secs), 1)
    out_len = max([table_off + nsec * SECTION] + [s[4] + s[3] for s in secs if s[3]])
    img = bytearray(out_len)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x40)
    img[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", img, 0x44, machine, nsec, 0, 0, 0, opt_size, 0x0002 | (0x0020 if plus else 0x0100))
    magic = 0x20B if plus else 0x10B
    code = sum(s[3] for s in secs if s[5] & 0x20)
    o = 0x58
    struct.pack_into("<HBBIII", img, o, magic, 0, 0, code, 0, 0)
    struct.pack_into("<II", img, o + 16, fields["entry"], fields["base_code"])
    if plus:
        struct.pack_into("<Q", img, o + 24, fields["image_base"])
    else:  # the base of data is not kept by a TE
        struct.pack_into("<I", img, o + 28, fields["image_base"] & 0xFFFFFFFF)
    struct.pack_into("<II", img, o + 32, 1, 1)  # section and file alignment
    struct.pack_into("<III", img, o + 56, size_of_image, table_off + nsec * SECTION, 0)  # image, headers, checksum
    struct.pack_into("<HH", img, o + 68, fields["subsystem"], 0)
    dirs_at = o + fixed
    struct.pack_into("<I", img, dirs_at - 4, ndirs)
    for idx, key in ((5, "reloc"), (6, "debug")):
        if idx < ndirs:
            struct.pack_into("<II", img, dirs_at + idx * 8, *fields[key])
    table = read_at(f, offset + TE_HEADER, nsec * SECTION)
    img[table_off:table_off + nsec * SECTION] = table
    for name, vsize, rva, rawsize, ptr, flags in secs:
        if rawsize:
            data = read_at(f, offset + ptr - stripped + fields["bias"], rawsize)
            if len(data) != rawsize:
                raise NotThisFormat("TE section data is truncated")
            img[ptr:ptr + rawsize] = data
    return bytes(img)


class UefiTe(Handler):
    name = "uefi-te"
    fmt = "uefi-te"
    magics = [(0, TE_MAGIC)]
    priority = 40
    carvable = False  # a two-byte magic: recognised at the start of a file (an FFS TE section) only

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        got = _parse(f, 0, size)
        if got is None:
            return None
        end = max([TE_HEADER + len(got[1]) * SECTION]
                  + [s[4] - got[0]["stripped"] + got[0]["bias"] + s[3] for s in got[1] if s[3]])
        return self.match(0, end, machine=MACHINES[got[0]["machine"]], sections=len(got[1]))

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            end = f.tell() if length is None else min(f.tell(), offset + length)
            got = _parse(f, offset, end)
            if got is None:
                raise NotThisFormat("not a TE image")
            fields, secs = got
            pe = rebuild_pe(f, offset, fields, secs)
        ctx.meta.update(machine=MACHINES[fields["machine"]], subsystem=SUBSYSTEMS[fields["subsystem"]],
                        image_base=f"{fields['image_base']:#x}", entry=f"{fields['entry']:#x}")
        ctx.add_file("image.efi", pe, meta={"rebuilt_from": "te"})


HANDLERS = [UefiTe]
