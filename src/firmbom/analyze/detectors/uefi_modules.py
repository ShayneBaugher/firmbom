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

import re

from ...model import ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN, Candidate, Evidence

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


def detect_uefi_modules(view, facts) -> list[Candidate]:
    edk2_files: list[str] = []
    edk2_pkgs: dict[str, int] = {}
    edk2_mods: set[str] = set()
    edk2_ev: list[Evidence] = []
    vendor: dict[str, tuple[list[str], set[str], list[Evidence], tuple]] = {}
    out: list[Candidate] = []
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        node = nodes[0]
        meta = node.meta or {}
        guid = meta.get("uefi_guid")
        if not guid or node.fmt not in ("pe", "mz", None, "data"):
            continue
        paths = sorted(n.path for n in nodes)
        pdb = ""
        if node.fmt in ("pe", "mz"):
            pdb = (facts.pe(node) or {}).get("pdb_path") or ""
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
        if node.fmt not in ("pe", "mz") and not name:
            continue  # raw data sections without a module name are not modules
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
