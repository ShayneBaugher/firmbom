"""PE (Windows / UEFI / .NET) facts.

Uses ``pefile`` (fast_load, only the directories needed) when it is importable. When it is
missing or fails, falls back to a bounded hand-written header parse that yields the machine,
subsystem, DLL flag, timestamp, .NET flag and signed flag only. Never raises.
"""

from __future__ import annotations

import os
import struct
from typing import Any

try:  # optional at import time; the fallback covers its absence
    import pefile  # type: ignore
except Exception:  # noqa: BLE001
    pefile = None  # type: ignore

MAX_HDR_READ = 64 << 10
MAX_ERRORS = 50

# IMAGE_DIRECTORY_ENTRY indices
DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_SECURITY = 4
DIR_DEBUG = 6
DIR_CLR = 14

IMAGE_DEBUG_TYPE_CODEVIEW = 2
IMAGE_FILE_DLL = 0x2000

MACHINE_ARCH = {
    0x014C: "x86",
    0x8664: "x86_64",
    0x01C0: "arm",
    0x01C4: "arm",
    0xAA64: "aarch64",
    0x0200: "ia64",
    0x0166: "mips",
    0x0162: "mips",
    0x0168: "mips",
    0x0266: "mips",
    0x0366: "mips",
    0x0466: "mips",
    0x01F0: "ppc",
    0x01F1: "ppc",
    0x5032: "riscv32",
    0x5064: "riscv64",
}


def _empty() -> dict[str, Any]:
    return {
        "machine": None,
        "arch": None,
        "subsystem": None,
        "is_dll": False,
        "timestamp": None,
        "imports": [],
        "exports_count": 0,
        "pdb_path": None,
        "is_dotnet": False,
        "dotnet": None,  # analyze.dotnet.assembly_identity for managed images
        "signed": False,
        "signer": None,  # authenticode_signer() of the certificate table
        "version_info": {},
        "file_version": None,
        "product_version": None,
        "pefile_used": False,
        "errors": [],
    }


def _err(out: dict, msg: str) -> None:
    if len(out["errors"]) < MAX_ERRORS:
        out["errors"].append(str(msg)[:300])


def _arch(machine: int | None) -> str | None:
    if machine is None:
        return None
    return MACHINE_ARCH.get(machine, f"unknown-0x{machine:04x}")


def pe_facts(path) -> dict[str, Any]:
    """Facts for the PE file at ``path``. Never raises."""
    out = _empty()
    try:
        size = os.path.getsize(path)
    except OSError as e:
        _err(out, f"stat: {e}")
        return out

    if pefile is None:
        _err(out, "pefile not installed; header-only parse")
        _minimal(path, size, out)
        _dotnet(path, size, out)
        return out

    pe = None
    try:
        pe = pefile.PE(path, fast_load=True)
    except Exception as e:  # noqa: BLE001
        _err(out, f"pefile: {type(e).__name__}: {e}")
        _minimal(path, size, out)
        _dotnet(path, size, out)
        return out

    try:
        out["pefile_used"] = True
        _with_pefile(pe, size, out)
    except Exception as e:  # noqa: BLE001
        _err(out, f"pefile parse: {type(e).__name__}: {e}")
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass
    _dotnet(path, size, out)
    return out


MAX_DOTNET_READ = 128 << 20


def _dotnet(path, size: int, out: dict[str, Any]) -> None:
    if not out["is_dotnet"] or size > MAX_DOTNET_READ:
        return
    from .dotnet import assembly_identity
    try:
        with open(path, "rb") as f:
            out["dotnet"] = assembly_identity(f.read())
    except OSError as e:
        _err(out, f"read: {e}")


def _with_pefile(pe: Any, size: int, out: dict[str, Any]) -> None:
    fh = pe.FILE_HEADER
    out["machine"] = int(fh.Machine)
    out["arch"] = _arch(int(fh.Machine))
    out["timestamp"] = int(fh.TimeDateStamp)
    out["is_dll"] = bool(fh.Characteristics & IMAGE_FILE_DLL)
    oh = pe.OPTIONAL_HEADER
    out["subsystem"] = int(oh.Subsystem)

    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY[name] for name in (
                "IMAGE_DIRECTORY_ENTRY_EXPORT", "IMAGE_DIRECTORY_ENTRY_IMPORT",
                "IMAGE_DIRECTORY_ENTRY_RESOURCE", "IMAGE_DIRECTORY_ENTRY_DEBUG")
        ])
    except Exception as e:  # noqa: BLE001
        _err(out, f"data directories: {type(e).__name__}: {e}")

    # imports
    dlls: list[str] = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        name = entry.dll
        if isinstance(name, bytes):
            name = name.decode("utf-8", "replace")
        if name and len(dlls) < 2000:
            dlls.append(name)
    out["imports"] = dlls

    # exports
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp is not None:
        out["exports_count"] = len(getattr(exp, "symbols", []) or [])

    # PDB path from the CodeView debug record
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
        try:
            if dbg.struct.Type != IMAGE_DEBUG_TYPE_CODEVIEW:
                continue
            pdb = getattr(dbg.entry, "PdbFileName", None)
            if pdb:
                if isinstance(pdb, bytes):
                    pdb = pdb.decode("utf-8", "replace")
                out["pdb_path"] = pdb.rstrip("\0")
                break
        except Exception as e:  # noqa: BLE001
            _err(out, f"debug directory: {type(e).__name__}: {e}")

    # version resources
    info: dict[str, str] = {}
    for fi in getattr(pe, "FileInfo", []) or []:
        for entry in fi or []:
            if getattr(entry, "Key", b"") != b"StringFileInfo":
                continue
            for table in getattr(entry, "StringTable", []) or []:
                for k, v in (table.entries or {}).items():
                    key = k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)
                    val = v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)
                    if len(info) < 200:
                        info.setdefault(key, val)
    out["version_info"] = info
    fixed = getattr(pe, "VS_FIXEDFILEINFO", None)
    if fixed:
        ffi = fixed[0]
        out["file_version"] = _dotted(ffi.FileVersionMS, ffi.FileVersionLS)
        out["product_version"] = _dotted(ffi.ProductVersionMS, ffi.ProductVersionLS)
    if not out["file_version"] and info.get("FileVersion"):
        out["file_version"] = info["FileVersion"]
    if not out["product_version"] and info.get("ProductVersion"):
        out["product_version"] = info["ProductVersion"]

    # directory flags (not parsed with pefile: read straight from the data directory table)
    dd = oh.DATA_DIRECTORY
    if len(dd) > DIR_SECURITY:
        out["signed"] = bool(dd[DIR_SECURITY].VirtualAddress and dd[DIR_SECURITY].Size)
        if out["signed"]:
            off, n = int(dd[DIR_SECURITY].VirtualAddress), int(dd[DIR_SECURITY].Size)
            if 0 < off < size and 8 < n <= MAX_CERT_TABLE and off + n <= size:
                try:
                    out["signer"] = authenticode_signer(bytes(pe.__data__[off:off + n]))
                except Exception as e:  # noqa: BLE001
                    _err(out, f"authenticode: {type(e).__name__}: {e}")
    if len(dd) > DIR_CLR:
        out["is_dotnet"] = bool(dd[DIR_CLR].VirtualAddress and dd[DIR_CLR].Size)


MAX_CERT_TABLE = 1 << 20
_EKU_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
_EKU_TIMESTAMP = "1.3.6.1.5.5.7.3.8"


def authenticode_signer(table: bytes) -> dict[str, str] | None:
    """Subject of the code-signing certificate in a WIN_CERTIFICATE table (PKCS#7 SignedData).

    The signer is the end-entity certificate (one that issues no other certificate in the bundle) with
    the code-signing EKU; a timestamping authority's certificate, also carried in the bundle, is skipped.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import pkcs7

    length, _rev, ctype = struct.unpack_from("<IHH", table)
    if ctype != 2 or not 8 < length <= len(table):  # WIN_CERT_TYPE_PKCS_SIGNED_DATA
        return None
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # real signatures are often BER-encoded; the library falls back
        certs = pkcs7.load_der_pkcs7_certificates(table[8:length])
    issuers = {c.issuer.rfc4514_string() for c in certs if c.issuer != c.subject}

    def eku(c) -> set[str]:
        try:
            return {u.dotted_string for u in c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value}
        except x509.ExtensionNotFound:
            return set()

    leaves = [c for c in certs if c.subject.rfc4514_string() not in issuers]
    pick = next((c for c in leaves if _EKU_CODE_SIGNING in eku(c)), None) or next(
        (c for c in leaves if _EKU_TIMESTAMP not in eku(c)), None)
    if pick is None:
        return None

    def attr(name, oid) -> str:
        v = name.get_attributes_for_oid(oid)
        return str(v[0].value) if v else ""

    from cryptography.x509.oid import NameOID
    return {k: v for k, v in (("subject_cn", attr(pick.subject, NameOID.COMMON_NAME)),
                              ("subject_o", attr(pick.subject, NameOID.ORGANIZATION_NAME)),
                              ("issuer_cn", attr(pick.issuer, NameOID.COMMON_NAME)),
                              ("serial", format(pick.serial_number, "x"))) if v}


def _dotted(ms: int, ls: int) -> str:
    return f"{(ms >> 16) & 0xFFFF}.{ms & 0xFFFF}.{(ls >> 16) & 0xFFFF}.{ls & 0xFFFF}"


def _minimal(path, size: int, out: dict[str, Any]) -> None:
    """Header-only parse. Bounded reads; every offset is checked against the header buffer."""
    try:
        with open(path, "rb") as f:
            data = f.read(min(size, MAX_HDR_READ))
    except OSError as e:
        _err(out, f"read: {e}")
        return
    if len(data) < 64 or data[:2] != b"MZ":
        _err(out, "not a PE file (no MZ header)")
        return
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if lfanew < 0x40 or lfanew + 24 > len(data) or data[lfanew:lfanew + 4] != b"PE\0\0":
        _err(out, "no PE signature at e_lfanew")
        return
    machine, nsec, timestamp, _symp, _nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", data, lfanew + 4)
    out["machine"] = machine
    out["arch"] = _arch(machine)
    out["timestamp"] = timestamp
    out["is_dll"] = bool(chars & IMAGE_FILE_DLL)
    opt = lfanew + 24
    if opt + 2 > len(data):
        _err(out, "truncated optional header")
        return
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        _err(out, f"bad optional header magic 0x{magic:x}")
        return
    if opt + 70 <= len(data):
        out["subsystem"] = struct.unpack_from("<H", data, opt + 68)[0]
    dd_off = opt + (96 if magic == 0x10B else 112)
    if dd_off + 8 * 15 <= len(data) and opt_size >= (dd_off - opt) + 8 * 15:
        sec_rva, sec_size = struct.unpack_from("<II", data, dd_off + 8 * DIR_SECURITY)
        clr_rva, clr_size = struct.unpack_from("<II", data, dd_off + 8 * DIR_CLR)
        out["signed"] = bool(sec_rva and sec_size)
        out["is_dotnet"] = bool(clr_rva and clr_size)
    else:
        _err(out, "data directory table truncated")
