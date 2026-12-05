"""Mach-O facts (thin and fat binaries). Pure Python, bounded reads, never raises.

Thin files: cputype/arch, filetype, LC_ID_DYLIB, LC_LOAD_*DYLIB names, LC_BUILD_VERSION or
LC_VERSION_MIN_* (platform, minos, sdk), LC_UUID. Fat files: ``{"fat": True, "archs": [...]}``
with one thin result per slice.
"""

from __future__ import annotations

import os
import struct
from typing import Any, BinaryIO

from .der import parse_entitlements_der
from .plist import parse_plist

MAX_CMDS_READ = 4 << 20
MAX_NCMDS = 10000
MAX_FAT_ARCHS = 64
MAX_ERRORS = 50

MH_MAGIC = {
    b"\xce\xfa\xed\xfe": ("<", 32),
    b"\xcf\xfa\xed\xfe": ("<", 64),
    b"\xfe\xed\xfa\xce": (">", 32),
    b"\xfe\xed\xfa\xcf": (">", 64),
}
FAT_MAGICS = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")

CPU_ARCH = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "aarch64",
    0x0200000C: "arm64_32",
    18: "ppc",
    0x01000012: "ppc64",
}

FILETYPES = {
    1: "object", 2: "execute", 3: "fvmlib", 4: "core", 5: "preload", 6: "dylib",
    7: "dylinker", 8: "bundle", 9: "dylib_stub", 10: "dsym", 11: "kext_bundle",
}

PLATFORMS = {
    1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 5: "bridgeos", 6: "macos_catalyst",
    7: "ios_simulator", 8: "tvos_simulator", 9: "watchos_simulator", 10: "driverkit",
}

LC_UUID = 0x1B
LC_ID_DYLIB = 0x0D
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0  # SuperBlob: the code signature's blobs, big-endian
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171  # the XML entitlements blob
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 7  # verified against apple-codesign's CodeSigningSlot (EntitlementsDer = 7)
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172  # and its blob magic (EntitlementsDer = 0xfade7172)
MAX_SIGNATURE = 1 << 20
MAX_ENTITLEMENTS = 256 << 10
MAX_ENTITLEMENT_KEYS = 200
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_VERSION_MIN_WATCHOS = 0x30
LC_VERSION_MIN_TVOS = 0x2F
DYLIB_CMDS = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB)
VERSION_MIN_PLATFORM = {
    LC_VERSION_MIN_MACOSX: 1,
    LC_VERSION_MIN_IPHONEOS: 2,
    LC_VERSION_MIN_TVOS: 3,
    LC_VERSION_MIN_WATCHOS: 4,
}


def _empty() -> dict[str, Any]:
    return {
        "fat": False,
        "endian": None,
        "is_64": None,
        "cputype": None,
        "arch": None,
        "filetype": None,
        "dylib_id": None,
        "dylibs": [],
        "build_versions": [],
        "uuid": None,
        "errors": [],
    }


def _ver(v: int) -> str:
    return f"{(v >> 16) & 0xFFFF}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def _err(out: dict, msg: str) -> None:
    if len(out["errors"]) < MAX_ERRORS:
        out["errors"].append(str(msg)[:300])


def macho_facts(path) -> dict[str, Any]:
    """Facts for the Mach-O file at ``path`` (thin or fat). Never raises."""
    out = _empty()
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            head = f.read(4)
            if head in FAT_MAGICS:
                return _fat(f, size, out, head == FAT_MAGICS[1])
            _thin(f, 0, size, out)
    except Exception as e:  # noqa: BLE001
        _err(out, f"{type(e).__name__}: {e}")
    return out


class _Window:
    """Read-only view of [base, base+length) of a file."""

    def __init__(self, f: BinaryIO, base: int, length: int):
        self.f = f
        self.base = base
        self.length = max(0, length)

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or n <= 0 or off >= self.length:
            return b""
        n = min(n, self.length - off)
        self.f.seek(self.base + off)
        return self.f.read(n)


def _fat(f: BinaryIO, size: int, out: dict[str, Any], is64: bool) -> dict[str, Any]:
    win = _Window(f, 0, size)
    out["fat"] = True
    hdr = win.read(4, 4)
    if len(hdr) < 4:
        _err(out, "truncated fat header")
        return out
    nfat = struct.unpack_from(">I", hdr, 0)[0]
    if nfat > MAX_FAT_ARCHS:
        _err(out, f"fat arch count {nfat} capped at {MAX_FAT_ARCHS}")
    nfat_read = min(nfat, MAX_FAT_ARCHS)
    ent = 32 if is64 else 20
    table = win.read(8, nfat_read * ent)
    archs: list[dict[str, Any]] = []
    for i in range(len(table) // ent):
        if is64:
            cputype, _sub, off, sz, _align, _res = struct.unpack_from(">iiQQII", table, i * ent)
        else:
            cputype, _sub, off, sz, _align = struct.unpack_from(">iiiii", table, i * ent)
        slice_out = _empty()
        slice_out["cputype"] = cputype & 0xFFFFFFFF
        slice_out["arch"] = CPU_ARCH.get(cputype & 0xFFFFFFFF, f"unknown-{cputype & 0xFFFFFFFF:#x}")
        if off <= 0 or sz <= 0 or off >= size:
            _err(slice_out, f"slice {i} has bad offset/size")
        else:
            length = min(sz, size - off)
            _thin(f, off, length, slice_out)
        archs.append(slice_out)
    if not archs:
        _err(out, "no fat architectures")
    out["archs"] = archs
    return out


def _thin(f: BinaryIO, base: int, length: int, out: dict[str, Any]) -> None:
    win = _Window(f, base, length)
    magic = win.read(0, 4)
    if magic not in MH_MAGIC:
        _err(out, "not a Mach-O file (bad magic)")
        return
    endian, bits = MH_MAGIC[magic]
    out["endian"] = "le" if endian == "<" else "be"
    out["is_64"] = bits == 64
    hsize = 32 if bits == 64 else 28
    hdr = win.read(0, hsize)
    if len(hdr) < hsize:
        _err(out, "truncated Mach-O header")
        return
    _m, cputype, _sub, filetype, ncmds, sizeofcmds, _flags = struct.unpack_from(endian + "IiiIIII", hdr, 0)
    cputype &= 0xFFFFFFFF
    out["cputype"] = cputype
    out["arch"] = CPU_ARCH.get(cputype, f"unknown-{cputype:#x}")
    out["filetype"] = FILETYPES.get(filetype, f"unknown-{filetype}")

    cmds = win.read(hsize, min(sizeofcmds, MAX_CMDS_READ))
    if len(cmds) < sizeofcmds:
        _err(out, "load commands truncated")
    pos = 0
    count = 0
    while pos + 8 <= len(cmds) and count < min(ncmds, MAX_NCMDS):
        count += 1
        cmd, cmdsize = struct.unpack_from(endian + "II", cmds, pos)
        if cmdsize < 8 or pos + cmdsize > len(cmds):
            _err(out, f"bad load command size at {pos}")
            break
        body = cmds[pos:pos + cmdsize]
        try:
            _command(endian, cmd, body, out)
            if cmd == LC_CODE_SIGNATURE and len(body) >= 16:
                dataoff, datasize = struct.unpack_from(endian + "II", body, 8)
                ents = _entitlements(win, dataoff, datasize)
                if ents is not None:
                    out["entitlements"] = ents
        except Exception as e:  # noqa: BLE001
            _err(out, f"load command 0x{cmd:x}: {type(e).__name__}: {e}")
        pos += cmdsize


def _command(endian: str, cmd: int, body: bytes, out: dict[str, Any]) -> None:
    if cmd == LC_ID_DYLIB and len(body) >= 24:
        name_off, ts, cur, compat = struct.unpack_from(endian + "IIII", body, 8)
        out["dylib_id"] = {
            "name": _cstr(body, name_off),
            "current_version": _ver(cur),
            "compat_version": _ver(compat),
        }
    elif cmd in DYLIB_CMDS and len(body) >= 24:
        name_off = struct.unpack_from(endian + "I", body, 8)[0]
        name = _cstr(body, name_off)
        if name and len(out["dylibs"]) < 2000:
            out["dylibs"].append(name)
    elif cmd == LC_BUILD_VERSION and len(body) >= 24:
        plat, minos, sdk = struct.unpack_from(endian + "III", body, 8)
        out["build_versions"].append({
            "platform": PLATFORMS.get(plat, f"unknown-{plat}"),
            "minos": _ver(minos),
            "sdk": _ver(sdk),
        })
    elif cmd in VERSION_MIN_PLATFORM and len(body) >= 16:
        minos, sdk = struct.unpack_from(endian + "II", body, 8)
        out["build_versions"].append({
            "platform": PLATFORMS[VERSION_MIN_PLATFORM[cmd]],
            "minos": _ver(minos),
            "sdk": _ver(sdk),
        })
    elif cmd == LC_UUID and len(body) >= 24:
        out["uuid"] = body[8:24].hex()
    elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and len(body) >= 20:
        # cryptid 1: the code is encrypted (FairPlay, as App Store builds ship it); its bytes are not analysable.
        # The field is recorded only when the command is present, so binaries without it keep the same facts.
        cryptoff, cryptsize, cryptid = struct.unpack_from(endian + "III", body, 8)
        out["encryption"] = {"cryptid": cryptid, "cryptoff": cryptoff, "cryptsize": cryptsize}


def _plain(v: Any) -> Any:
    """An entitlement value the facts can hold (text, number, boolean, list of text); anything else is dropped."""
    if isinstance(v, (bool, int, str)):
        return v
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return v
    return None


def _entitlements(win: _Window, dataoff: int, datasize: int) -> dict[str, Any] | None:
    """The entitlements of a code signature (the XML blob in the SuperBlob), or None when there is none or it does
    not parse. Bounded: the signature, the blob and the key count are capped."""
    if datasize < 12 or datasize > MAX_SIGNATURE:
        return None
    blob = win.read(dataoff, datasize)
    if len(blob) < 12 or struct.unpack_from(">I", blob, 0)[0] != CSMAGIC_EMBEDDED_SIGNATURE:
        return None
    count = struct.unpack_from(">I", blob, 8)[0]
    slots: dict[int, int] = {}
    for i in range(min(count, 64)):
        pos = 12 + 8 * i
        if pos + 8 > len(blob):
            break
        slot, off = struct.unpack_from(">II", blob, pos)
        if slot in (CSSLOT_ENTITLEMENTS, CSSLOT_DER_ENTITLEMENTS):
            slots.setdefault(slot, off)
    # the XML slot first; the DER slot (iOS 15 and later signatures) carries the same entitlements
    for slot, magic, parse in ((CSSLOT_ENTITLEMENTS, CSMAGIC_EMBEDDED_ENTITLEMENTS, parse_plist),
                               (CSSLOT_DER_ENTITLEMENTS, CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, parse_entitlements_der)):
        if slot not in slots:
            continue
        off = slots[slot]
        if off + 8 > len(blob):
            return None
        got, length = struct.unpack_from(">II", blob, off)
        if got != magic or length < 8 or length > MAX_ENTITLEMENTS or off + length > len(blob):
            return None
        try:
            doc = parse(blob[off + 8:off + length])
        except ValueError:
            return None
        if not isinstance(doc, dict):
            return None
        out: dict[str, Any] = {}
        for key in sorted(doc)[:MAX_ENTITLEMENT_KEYS]:
            value = _plain(doc[key])
            if value is not None:
                out[key] = value
        return out
    return None


def _cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\0", off)
    if end < 0:
        end = len(buf)
    return buf[off:end].decode("utf-8", "replace")
