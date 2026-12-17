"""UEFI modules unpacked from firmware volumes (see extract/handlers/uefi.py).

* Modules whose PE debug path (CodeView PDB/DLL path written by the EDK II build) lies in a TianoCore
  package (``MdeModulePkg``, ``OvmfPkg``, ``NetworkPkg``, ...) are EDK II code: one ``edk2`` component owns
  them and lists the packages and modules.
* Modules from known BIOS-vendor packages (``AmiModulePkg``, ``InsydeModulePkg``, ...) belong to that
  vendor's UEFI product.
* Every other module is listed on its own under its UI name, with its FFS GUID, file type and version
  section, so a UEFI image reads as a module inventory rather than anonymous PE files.
"""

from __future__ import annotations

import posixpath
import re
import struct

from ...model import ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN, Candidate, Evidence
from ._util import item

EDK2_PACKAGES = frozenset("""
MdePkg MdeModulePkg UefiCpuPkg OvmfPkg NetworkPkg SecurityPkg CryptoPkg ShellPkg FatPkg PcAtChipsetPkg
SourceLevelDebugPkg IntelFsp2Pkg IntelFsp2WrapperPkg UefiPayloadPkg ArmPkg ArmPlatformPkg ArmVirtPkg EmbeddedPkg
DynamicTablesPkg RedfishPkg StandaloneMmPkg SignedCapsulePkg IntelFrameworkModulePkg IntelFrameworkPkg
EdkCompatibilityPkg DuetPkg EmulatorPkg UnitTestFrameworkPkg PrmPkg FmpDevicePkg MinPlatformPkg
IntelSiliconPkg UefiCpuPkg OvmfPkg EdkShellPkg Edk2Module
""".split())
VENDOR_PACKAGES = (
    (re.compile(r"^Ami"), "ami-aptio", "American Megatrends", "AMI Aptio UEFI firmware"),
    (re.compile(r"^Insyde"), "insyde-h2o", "Insyde Software", "Insyde H2O UEFI firmware"),
    (re.compile(r"^Phoenix"), "phoenix-securecore", "Phoenix Technologies", "Phoenix SecureCore UEFI firmware"),
)
PKG_RE = re.compile(r"(?:^|[\\/])([A-Za-z0-9_]+Pkg)[\\/]")
MODULE_RE = re.compile(r"[\\/]([^\\/]+?)(?:[\\/]DEBUG)?[\\/][^\\/]+\.(?:pdb|dll|debug|efi)$", re.I)
MAX_TE = 8 << 20
TE_HEADER = 40
CODEVIEW = 2
_CV_PATH = re.compile(rb"(?:RSDS[\s\S]{20}|NB10[\s\S]{12})([\x20-\x7e]{4,260}?\.(?:pdb|dll|debug|efi))\x00", re.I)


def te_debug_path(data: bytes) -> str:
    """CodeView path of a Terse Executable (``VZ``; PI spec vol. 1): the debug data directory is the second
    of the header's two, its RVAs are shifted by ``StrippedSize - 40``. Falls back to the first CodeView
    record anywhere in the image (PEI modules in compressed volumes are sometimes stored as plain PE)."""
    if data[:2] == b"VZ" and len(data) >= TE_HEADER:
        stripped = struct.unpack_from("<H", data, 6)[0]
        dbg_rva, dbg_size = struct.unpack_from("<II", data, 32)
        delta = stripped - TE_HEADER
        off = dbg_rva - delta
        for i in range(min(dbg_size // 28, 16)):
            e = off + i * 28
            if e < 0 or e + 28 > len(data):
                break
            typ, size, rva, _ptr = struct.unpack_from("<IIII", data, e + 12)
            if typ != CODEVIEW:
                continue
            m = _CV_PATH.match(data, max(0, rva - delta), max(0, rva - delta) + size + 1)
            if m:
                return m.group(1).decode("ascii")
    m = _CV_PATH.search(data)
    return m.group(1).decode("ascii") if m else ""


def _te_debug_path(view, node) -> str:
    with open(view.blob_path(node), "rb") as f:
        return te_debug_path(f.read(MAX_TE))


def detect_uefi_modules(view, facts) -> list[Candidate]:
    edk2_files: list[str] = []
    edk2_pkgs: dict[str, int] = {}
    edk2_mods: set[str] = set()
    edk2_ev: list[Evidence] = []
    vendor: dict[str, tuple[list[str], set[str], list[Evidence], tuple]] = {}
    out: list[Candidate] = []
    # One FFS file = one directory of section files (image, depex, raw, ...). The module's executable decides
    # whose the whole FFS file is; identical side sections (a common depex) of different modules stay apart.
    ffs: dict[str, list] = {}
    for n in view.leaf_files():
        if (n.meta or {}).get("uefi_guid"):
            ffs.setdefault(posixpath.dirname(n.path), []).append(n)
    pdb_cache: dict[str, str] = {}
    for _, members in sorted(ffs.items()):
        with item(facts, members[0].path):
            members.sort(key=lambda n: n.path)
            execs = [n for n in members if n.fmt in ("pe", "mz") or n.path.endswith((".efi", ".te"))]
            node = execs[0] if execs else members[0]
            meta = node.meta or {}
            guid = meta.get("uefi_guid")
            paths = [n.path for n in members]
            pdb = ""
            for x in execs:
                if x.sha256 not in pdb_cache:
                    pdb_cache[x.sha256] = ""
                    with item(facts, x.path):  # an unreadable image: the module stays, without its debug path
                        p = (facts.pe(x) or {}).get("pdb_path") or "" if x.fmt in ("pe", "mz") else ""
                        if not p and (x.size or 0) <= MAX_TE:
                            p = _te_debug_path(view, x)
                        pdb_cache[x.sha256] = str(p)
                pdb = pdb or pdb_cache[x.sha256]
            pkgs = PKG_RE.findall(pdb)
            pkg = pkgs[-1] if pkgs else ""
            name = meta.get("uefi_name") or ""
            m = MODULE_RE.search(pdb)
            module = name or (m.group(1) if m else "")
            if pkg in EDK2_PACKAGES:
                edk2_files += paths
                edk2_pkgs[pkg] = edk2_pkgs.get(pkg, 0) + 1
                if module:
                    edk2_mods.add(module)
                if len(edk2_ev) < 20:
                    edk2_ev.append(Evidence("uefi:edk2-debug-path", "EDK II package in the module's debug path",
                                            node.path, pdb[:200], 0.85))
                continue
            vend = next((v for v in VENDOR_PACKAGES if pkg and v[0].search(pkg)), None)
            if vend is not None:
                files, mods, evs, _ = vendor.setdefault(vend[1], ([], set(), [], vend))
                files += paths
                if module:
                    mods.add(module)
                if len(evs) < 20:
                    evs.append(Evidence("uefi:vendor-debug-path", f"{vend[3]} package in the debug path", node.path,
                                        pdb[:200], 0.8))
                continue
            if not execs and not name:
                continue  # raw data without a module name is not a module
            props = {"firmbom:uefi_guid": guid, "firmbom:uefi_file_type": str(meta.get("uefi_file_type") or "")}
            if pkg:
                props["firmbom:uefi_package"] = pkg
            if pdb:
                props["firmbom:pdb_path"] = pdb[:300]
            out.append(Candidate(
                name=module or guid, version=(meta.get("uefi_version") or None), type="firmware",
                origin=ORIGIN_UNKNOWN, files=paths, group_key=f"uefi:{guid}", owns_files=True, properties=props,
                description=f"UEFI {props['firmbom:uefi_file_type'] or 'module'}",
                evidence=[Evidence("uefi:ffs", "UEFI FFS file", node.path,
                                   f"GUID {guid}" + (f", UI {name}" if name else ""), 0.7)]))
    if edk2_files:
        out.append(Candidate(
            name="edk2", version=None, type="firmware", supplier="TianoCore project", origin=ORIGIN_OSS,
            licenses=["BSD-2-Clause-Patent"], cpe="tianocore:edk2", purl_type="generic", files=sorted(set(edk2_files)),
            group_key="sig:edk2", owns_files=True, evidence=edk2_ev,
            properties={"firmbom:uefi_packages": ", ".join(f"{p} ({n})" for p, n in sorted(edk2_pkgs.items())),
                        "firmbom:uefi_modules": ", ".join(sorted(edk2_mods))[:4000],
                        "firmbom:category": "bootloader"}))
    for vid, (files, mods, evs, vend) in sorted(vendor.items()):
        out.append(Candidate(
            name=vid, version=None, type="firmware", supplier=vend[2], origin=ORIGIN_PROPRIETARY,
            licenses=["LicenseRef-proprietary"], purl_type="generic", files=sorted(set(files)),
            group_key=f"uefi-vendor:{vid}", owns_files=True, evidence=evs, description=vend[3],
            properties={"firmbom:uefi_modules": ", ".join(sorted(mods))[:4000], "firmbom:category": "bootloader"}))
    return out


DETECTORS = [detect_uefi_modules]
