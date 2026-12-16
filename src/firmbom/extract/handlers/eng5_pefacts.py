"""Identification facts of the PE32 / PE32+ / TE images of UEFI firmware volumes (``handlers/uefi.py`` emits them as
``<name>.efi`` and ``<name>.te`` with ``uefi_guid`` in their meta).

The engine calls ``module_facts`` for those members while it attaches a firmware volume's entries and stores the result as
``meta["pe_module"]``. Only what the image itself states is recorded; nothing is guessed from a name or a GUID:

* ``format``: ``pe32``, ``pe32+`` or ``te``; ``machine`` (COFF machine type, named); ``subsystem`` and ``module_type``
  (UEFI application, boot-service driver, runtime driver, SAL runtime driver, ROM image);
* ``entry_rva``, ``image_base``, ``image_size`` (PE only), ``timestamp`` (PE only; EDK II builds write 0 or a build-time
  value), ``dll`` (the DLL bit of the characteristics), ``sections`` (names, at most 16), ``signed`` (an Authenticode
  certificate table is present);
* ``pdb``: the CodeView path of the debug directory (``RSDS`` record: the build tree's path of the module, for an EDK II
  build ``.../MdeModulePkg/Core/Dxe/DxeMain/DEBUG/DxeCore.pdb``), with ``pdb_guid`` and ``pdb_age`` from an ``RSDS``
  record or ``pdb_signature`` and ``pdb_age`` from the ``NB10`` record EDK II's GenFw writes for some targets.

Layouts: Microsoft PE/COFF specification (https://learn.microsoft.com/windows/win32/debug/pe-format: COFF header,
optional header, data directories, debug directory, CodeView ``RSDS``), UEFI PI specification volume 1 "Terse Executable
(TE) Image Format" (40-byte header, debug directory the second of two data directories, RVAs unchanged, section data at
``PointerToRawData - (StrippedSize - 40)``). A TE keeps no timestamp, image size or certificate table; those keys are then absent.

Everything is read with bounded reads (headers, section table, the debug directory and its record); a malformed image
yields no facts, never an error. The module is a helper (no handler); ``HANDLERS`` is empty.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import Any

MACHINES = {0x14C: "i386", 0x1C2: "thumb", 0x1C4: "armnt", 0x8664: "x64", 0xAA64: "aarch64", 0x5064: "riscv64",
            0x6264: "loongarch64", 0xEBC: "ebc", 0x200: "ia64", 0x1C0: "arm"}
SUBSYSTEMS = {10: "efi-application", 11: "efi-boot-service-driver", 12: "efi-runtime-driver", 13: "efi-rom",
              14: "efi-sal-runtime-driver"}
MAX_SECTIONS = 96
MAX_NAMES = 16
CODEVIEW = 2
TE_HEADER = 40
READ_HEAD = 4096
MAX_PDB = 520
HANDLERS: list = []


def _read(f, offset: int, n: int) -> bytes:
    f.seek(offset)
    return f.read(n)


def _pdb(f, size: int, entries: bytes, convert) -> dict[str, Any]:
    """The first CodeView ``RSDS`` record of a debug directory (``entries`` holds up to 16 28-byte entries); ``convert``
    maps the entry's RVA to a file offset (None when it lies outside the image)."""
    for i in range(min(len(entries) // 28, 16)):
        typ, rsize, rva, ptr = struct.unpack_from("<IIII", entries, i * 28 + 12)
        if typ != CODEVIEW or rsize < 25:
            continue
        pos = convert(rva, ptr)
        if pos is None or pos + 24 > size:
            continue
        rec = _read(f, pos, min(rsize, MAX_PDB + 24, size - pos))
        if rec[:4] == b"NB10" and len(rec) >= 17:  # EDK II's GenFw writes this record for some targets (AArch64, ARM)
            raw, nul, _ = rec[16:].partition(b"\0")
            if raw and nul and len(raw) <= MAX_PDB:
                return {"pdb": raw.decode("utf-8", "replace"), "pdb_signature": struct.unpack_from("<I", rec, 8)[0],
                        "pdb_age": struct.unpack_from("<I", rec, 12)[0]}
            continue
        if rec[:4] != b"RSDS" or len(rec) < 25:
            continue
        raw, nul, _ = rec[24:].partition(b"\0")
        if not raw or not nul or len(raw) > MAX_PDB:  # no terminator inside the cap: a longer path is not reported cut
            continue
        g = rec[4:20]
        guid = (f"{int.from_bytes(g[:4], 'little'):08x}-{int.from_bytes(g[4:6], 'little'):04x}-"
                f"{int.from_bytes(g[6:8], 'little'):04x}-{g[8:10].hex()}-{g[10:].hex()}")
        return {"pdb": raw.decode("utf-8", "replace"), "pdb_guid": guid,
                "pdb_age": struct.unpack_from("<I", rec, 20)[0]}
    return {}


def _pe(f, size: int) -> dict[str, Any] | None:
    mz = _read(f, 0, 64)
    if len(mz) < 64 or mz[:2] != b"MZ":
        return None
    e = struct.unpack_from("<I", mz, 0x3C)[0]
    if e < 64 or e + 24 > size:
        return None
    hdr = _read(f, e, 24)
    if len(hdr) < 24 or hdr[:4] != b"PE\0\0":
        return None
    machine, nsec, stamp, _sym, _nsym, optsize, chars = struct.unpack_from("<HHIIIHH", hdr, 4)
    if not 0 < nsec <= MAX_SECTIONS or optsize < 96 or e + 24 + optsize > size:
        return None
    opt = _read(f, e + 24, optsize)
    magic = struct.unpack_from("<H", opt, 0)[0]
    if magic not in (0x10B, 0x20B):
        return None
    plus = magic == 0x20B
    dd = 112 if plus else 96
    if len(opt) < dd:
        return None
    entry = struct.unpack_from("<I", opt, 16)[0]
    base = struct.unpack_from("<Q", opt, 24)[0] if plus else struct.unpack_from("<I", opt, 28)[0]
    image_size = struct.unpack_from("<I", opt, 56)[0]
    subsystem = struct.unpack_from("<H", opt, 68)[0]
    ndd = struct.unpack_from("<I", opt, dd - 4)[0]
    dirs = [struct.unpack_from("<II", opt, dd + 8 * i) for i in range(min(ndd, 16)) if dd + 8 * i + 8 <= len(opt)]
    raw = _read(f, e + 24 + optsize, 40 * nsec)
    secs = []
    names = []
    for i in range(min(nsec, len(raw) // 40)):
        nm, vsize, rva, rsize, rptr = struct.unpack_from("<8sIIII", raw, 40 * i)
        secs.append((rva, max(vsize, rsize), rptr, rsize))
        if len(names) < MAX_NAMES:
            names.append(nm.split(b"\0", 1)[0].decode("latin-1"))

    def to_file(rva: int, ptr: int) -> int | None:
        for srva, span, rptr, rsize in secs:
            if srva <= rva < srva + span and rva - srva < rsize:
                off = rptr + rva - srva
                return off if off < size else None
        return ptr if 0 < ptr < size else None

    out: dict[str, Any] = {"format": "pe32+" if plus else "pe32", "machine": MACHINES.get(machine, f"{machine:#06x}"),
                           "subsystem": subsystem, "entry_rva": entry, "image_base": base, "image_size": image_size,
                           "timestamp": stamp, "dll": bool(chars & 0x2000), "sections": names}
    if len(dirs) > 4 and dirs[4][0] and dirs[4][1]:
        out["signed"] = True
    if len(dirs) > 6 and dirs[6][0] and dirs[6][1]:
        pos = to_file(dirs[6][0], 0)
        if pos is not None:
            out.update(_pdb(f, size, _read(f, pos, min(dirs[6][1], 28 * 16)), to_file))
    return out


def _te(f, size: int) -> dict[str, Any] | None:
    hdr = _read(f, 0, TE_HEADER)
    if len(hdr) < TE_HEADER or hdr[:2] != b"VZ":
        return None
    machine, nsec, subsystem, stripped, entry, _base_code, base, _rr, _rs, dbg_rva, dbg_size = struct.unpack_from(
        "<HBBHIIQIIII", hdr, 2)
    if not 0 < nsec <= MAX_SECTIONS or stripped < 0x20:
        return None
    table = _read(f, TE_HEADER, 40 * nsec)
    secs = []
    names = []
    for i in range(min(nsec, len(table) // 40)):
        nm, vsize, rva, rsize, rptr = struct.unpack_from("<8sIIII", table, 40 * i)
        # section data sits at PointerToRawData - (StrippedSize - 40): EDK II's TeStrippedOffset (BasePeCoffLib), checked
        # on real TE images (the first instruction of the entry point and the first base-relocation block land there)
        secs.append((rva, max(vsize, rsize), rptr - stripped + TE_HEADER, rsize))
        if len(names) < MAX_NAMES:
            names.append(nm.split(b"\0", 1)[0].decode("latin-1"))

    def to_file(rva: int, _ptr: int) -> int | None:
        for srva, span, pos, rsize in secs:
            if srva <= rva < srva + span and rva - srva < rsize:
                off = pos + rva - srva
                return off if 0 <= off < size else None
        # outside every section (a debug directory kept in the header area of a minimal image): the same shift as
        # the sections, from the RVA; the caller checks the CodeView signature there
        off = rva - stripped + TE_HEADER
        return off if 0 <= off < size else None

    out: dict[str, Any] = {"format": "te", "machine": MACHINES.get(machine, f"{machine:#06x}"), "subsystem": subsystem,
                           "entry_rva": entry, "image_base": base, "sections": names}
    if dbg_rva and dbg_size:
        pos = to_file(dbg_rva, 0)
        if pos is not None:
            out.update(_pdb(f, size, _read(f, pos, min(dbg_size, 28 * 16)), to_file))
    return out


def module_facts(path: Path) -> dict[str, Any] | None:
    """Facts of the PE or TE image in ``path``, or None when it is neither (or too damaged to read)."""
    try:
        with open(path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            head = _read(f, 0, 2)
            out = _te(f, size) if head == b"VZ" else _pe(f, size) if head == b"MZ" else None
    except (OSError, struct.error, ValueError):
        return None
    if out is not None:
        out["module_type"] = SUBSYSTEMS.get(out["subsystem"], f"subsystem-{out['subsystem']}")
    return out
