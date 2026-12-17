"""Corpus D: per-module presence in the image, from the build's own artefacts (host side; no firmbom code).

The truth lists every module of the build (west spdx packages for Zephyr, esp-idf-sbom components for ESP-IDF).
Not all of them are linked into the image: a Bluetooth controller library for another chip, OpenThread in a Wi-Fi
example, the toolchain. This module annotates each truth module with its presence per view:

    "present": {"headline": "yes"|"no"|"unknown", "elf": "yes"|"no"|"unknown"}
    "presence_basis": short text naming the evidence

Evidence, in order (ESP-IDF; Zephyr below):
  a. DWARF compile units of the item's unstripped ELF. A source-built module is present when a CU path lies under its
     directory. Directories: ``project_description.json`` build_component_info (``component-<name>``), the purl
     fragment ``#components/<path>`` when the SBOM gives one, and ``submodule-<path>`` = ``components/<path>``. The
     submodule path is matched with ``-`` and ``/`` read alike, because esp-idf-sbom joins the path with ``-`` where
     the directory has a ``/`` (``submodule-bt-controller/lib_esp32`` is ``components/bt/controller/lib_esp32``).
  b. Prebuilt archives (no source, so no CU): the defined global function symbols of each archive of the module
     (collected once per IDF version from the IDF image, see ``collect_prebuilt``). The module is present when at
     least ``K_YES`` of its UNIQUE symbols (defined in its own archives and no other module's archives of the build) are defined in the item's ELF symbol table. Archive evidence reads the
     ELF symbol table, not DWARF, so it works without debug info.
  c. ``bootloader`` (component-bootloader): headline = the bytes of bootloader.bin occur in the headline image; ELF
     = no (the bootloader is a separate image, not in the application ELF).
  d. A module with no directory and no archive is ``no`` ("build tool, not linked") only when the manifest names a
     tool (toolchain purl or name); otherwise ``unknown``.

Zephyr: the module's source list is the FileName entries of its ``<module>-sources`` package in spdx/zephyr.spdx
(paths relative to the module root). A module is present when a CU path ends with one of its listed files. Modules
are source-built, so there is no archive evidence. The headline image is the same build as the ELF, so its presence
is the ELF's presence.

Both views: the headline image is a conversion of the same linked code as the ELF, so the headline presence equals the
ELF presence for every module except the bootloader. Without DWARF every source-built module is ``unknown``, never
``no``.

Run: ``python -m bench.corpora._d_presence [--collect]`` (``--collect`` runs the IDF image once per IDF version that has
no prebuilt-libs file yet, then rewrites the built items through ``corpora.D.retruth``). Every item is annotated; the
held-out items print counts only.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .. import common

CORPUS = "D"
BENCH = Path(__file__).resolve().parent.parent
IDF_ROOT = "/opt/esp/idf"
PRESENCE_VERSION = 4  # 2: EMBEDDED modules (micro-ecc) decided by their symbols and the bootloader's bytes;
# 3: a prebuilt library whose archives all lie in other chips' directories is not in the build's link;
# 4: an archive symbol whose definition lies in a DWARF compile unit of the build's own source is not the archive's
# An archive module needs at least this many of its archives' defined global function symbols defined in the ELF symbol
# table. Measured on the 5 tuning ESP-IDF items (release v5.4.5 zip): archives not linked matched 0 to 6 symbols, with
# one 26 (the ESP32 BT library against a C3 image, a name overlap with a sibling library); archives linked matched 57
# and up (lowest real: esp_coex on ESP32 BLE). 30 lies in the gap.
# Measured on the 5 tuning ESP-IDF items (release v5.4.5 zip), unique symbols per module, M = of them defined in a
# section of the ELF (absolute symbols, which are ROM addresses, not counted). Unlinked modules reach at most M = 19
# (the C3 BT library on an ESP32 BLE image, names its own controller library also defines in source); every other
# unlinked module has M of 0 or 1. Linked ones start at M = 63 (esp_coex on an ESP32 BLE image). K_YES = 30 lies in
# the gap.
K_YES = 30


def application_modules(item_dir: Path, truth: dict[str, Any]) -> set[str]:
    """Names of the manifest modules that are the application's own code: their source directory is inside the
    project and not under its managed_components (third-party code the component manager fetched). The application
    is what the image is, not a module to find in it, so the scorer leaves these out of both metrics."""
    pd_file = item_dir / "project_description.json"
    if not pd_file.exists():
        return set()
    pd = json.loads(pd_file.read_text(encoding="utf-8"))
    project = (pd.get("project_path") or "").rstrip("/")
    if not project:
        return set()
    info = pd.get("build_component_info", {}) or {}
    out = set()
    for mod in truth["modules"]:
        d = _idf_dir(mod, info)
        if d and (d == project or d.startswith(project + "/")) and not d.startswith(project + "/managed_components/"):
            out.add(mod["name"])
    return out
BOOTLOADER_COMPONENT = "component-bootloader"

# Modules the manifest names with no source directory or archive of its own: key -> (symbol prefix their functions
# carry, bytes of a constant table any linked copy holds, compile unit of a look-alike that defines the same names).
# micro-ecc's source is bootloader/subproject/components/micro-ecc, linked by the bootloader only for signed apps.
# tinycrypt (components/bt/common/tinycrypt, which NimBLE links) is derived from micro-ecc: same uECC_* function
# names and same curve struct, so uECC_* symbols are micro-ecc's only when no tinycrypt ecc.c compile unit is in the
# ELF (corpus D's bleprph builds: 28 uECC_* functions, all from tinycrypt/src/ecc.c). IDF builds micro-ecc with
# secp256r1 only, and every use reaches that curve's struct: p then n as little-endian 32-bit words, back to back
# (mbedtls keeps p, b, gx, gy, n as separate arrays); the bootloader never links tinycrypt.
_P256_P = bytes.fromhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")[::-1]
_P256_N = bytes.fromhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")[::-1]
EMBEDDED: dict[str, tuple[str, bytes, str]] = {"micro-ecc": ("uECC_", _P256_P + _P256_N, "/tinycrypt/src/ecc.c")}


def _mod_key(name: str) -> str:
    n = name.strip().lower().replace("_", "-")
    for p in ("component-", "submodule-"):
        if n.startswith(p):
            n = n[len(p):]
    return n

YES, NO, UNKNOWN = "yes", "no", "unknown"


# ---------------------------------------------------------------- ELF readers (pyelftools; bench only)

def _attr(die: Any, name: str) -> str:
    a = die.attributes.get(name)
    if a is None:
        return ""
    v = a.value
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)


def elf_cu_paths(elf: Path) -> list[str] | None:
    """Full source paths of the DWARF compile units (comp_dir + name); None when the ELF has no DWARF."""
    from elftools.elf.elffile import ELFFile

    with elf.open("rb") as f:
        e = ELFFile(f)
        if not e.has_dwarf_info():
            return None
        out: set[str] = set()
        for cu in e.get_dwarf_info().iter_CUs():
            top = cu.get_top_DIE()
            name = _attr(top, "DW_AT_name")
            cdir = _attr(top, "DW_AT_comp_dir")
            if not name:
                continue
            full = name if name.startswith("/") or not cdir else cdir.rstrip("/") + "/" + name
            out.add(full)
        return sorted(out)


def elf_defined_symbols(elf: Path) -> set[str]:
    """Names of the symbols defined in a section of the ELF. Absolute symbols are left out: on these chips they are
    addresses of functions in the chip's ROM, given by linker scripts, so the code is not in the image (on an
    ESP32-C3 image without Bluetooth, 887 controller-library names are such ROM addresses and none is in a section)."""
    from elftools.elf.elffile import ELFFile

    with elf.open("rb") as f:
        e = ELFFile(f)
        sec = e.get_section_by_name(".symtab")
        if sec is None:
            return set()
        return {s.name for s in sec.iter_symbols() if s.name and s["st_shndx"] not in ("SHN_UNDEF", "SHN_ABS")}


def elf_source_defined(elf: Path, roots: list[str]) -> set[str]:
    """Names of the ELF's defined symbols whose address lies in a DWARF compile unit compiled from a source under one
    of ``roots`` (the build's component directories): their definition is the build's own source, not a prebuilt
    archive's (lwip's lwip_default_hooks.c defines lwip_hook_ip6_input, which openthread's library defines too).
    Empty when the ELF has no DWARF or no address ranges."""
    from elftools.elf.elffile import ELFFile

    roots = [r.rstrip("/") + "/" for r in roots if r]
    with elf.open("rb") as f:
        e = ELFFile(f)
        if not e.has_dwarf_info() or not roots:
            return set()
        dw = e.get_dwarf_info()
        aranges = dw.get_aranges()
        if aranges is None:
            return set()
        mine: dict[int, bool] = {}
        for cu in dw.iter_CUs():
            top = cu.get_top_DIE()
            name, cdir = _attr(top, "DW_AT_name"), _attr(top, "DW_AT_comp_dir")
            full = name if name.startswith("/") or not cdir else cdir.rstrip("/") + "/" + name
            mine[cu.cu_offset] = any(full.startswith(r) for r in roots)
        sec = e.get_section_by_name(".symtab")
        out: set[str] = set()
        for s in sec.iter_symbols() if sec is not None else ():
            if not s.name or s["st_shndx"] in ("SHN_UNDEF", "SHN_ABS"):
                continue
            off = aranges.cu_offset_at_addr(s["st_value"] & ~1)  # Thumb/RISC-V compressed bit, harmless elsewhere
            if off is not None and mine.get(off):
                out.add(s.name)
        return out


# ---------------------------------------------------------------- prebuilt archive symbols

def prebuilt_path(version: str) -> Path:
    return common.corpus_dir(CORPUS) / f"prebuilt-libs-idf-{version}.json"


def load_prebuilt(version: str) -> dict[str, list[str]]:
    p = prebuilt_path(version)
    if not p.exists():
        raise RuntimeError(f"D presence: {p} is missing; run python -m bench.corpora._d_presence --collect")
    return json.loads(p.read_text(encoding="utf-8"))["archives"]


ZIP_URL = "https://github.com/espressif/esp-idf/releases/download/v{v}/esp-idf-v{v}.zip"


def collect_from_zip(zip_file: Path, version: str, zip_url: str | None = None) -> Path:
    """Write prebuilt-libs-idf-<version>.json from a local copy of the ESP-IDF release zip (no Docker).

    The zip's SHA-256 and byte count are recorded in the file's ``source`` field. The URL is the release URL unless
    given. Nothing is extracted; the zip is read member by member (see _d_prebuilt.collect_zip).
    """
    import hashlib

    from . import _d_prebuilt as pb

    h = hashlib.sha256()
    size = 0
    with zip_file.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    url = zip_url or ZIP_URL.format(v=version)
    doc = pb.collect_zip(zip_file, url, h.hexdigest(), size, version)
    out = prebuilt_path(version)
    out.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    return out


def collect_prebuilt(version: str) -> Path:
    """Run the IDF build image once and save the defined global function symbols of its prebuilt archives."""
    from . import D as corpus_d  # lazy: corpora.D imports this module

    out = prebuilt_path(version)
    if out.exists():
        return out
    root = common.corpus_dir(CORPUS)
    args = ["docker", "run", "--rm", "--entrypoint", "python3",
            "-v", f"{root.as_posix()}:/out",
            "-v", f"{(BENCH / 'corpora').as_posix()}:/src:ro",
            corpus_d.IDF_TAG, "/src/_d_prebuilt.py", "--version", version, "--out", "/out"]
    p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=7200)
    if p.returncode != 0:
        raise RuntimeError(f"docker prebuilt collection failed: {p.stderr[-2000:]}")
    print(p.stdout[-1000:])
    return out


# ---------------------------------------------------------------- helpers

def _pkey(path: str) -> str:
    """Directory key with '-' and '/' read alike (esp-idf-sbom joins a submodule path with '-')."""
    return path.replace("-", "/").strip("/")


def _idf_rel(path: str) -> str | None:
    if path.startswith(IDF_ROOT + "/"):
        return path[len(IDF_ROOT) + 1:]
    return None


_CHIP_DIR = re.compile(r"^esp32(?:[a-z][0-9a-z]*)?$")


def _chip_dirs(archive: str) -> set[str]:
    """The ESP chip names among an archive path's directories (components/openthread/lib/esp32c3/x.a -> {esp32c3});
    empty when no directory is a chip name (the archive is not per target)."""
    return {d for d in archive.split("/")[:-1] if _CHIP_DIR.match(d)}


def _idf_info(item_dir: Path) -> dict[str, dict[str, Any]]:
    pd = json.loads((item_dir / "project_description.json").read_text(encoding="utf-8"))
    return pd.get("build_component_info", {}) or {}


def _idf_dir(mod: dict[str, Any], info: dict[str, dict[str, Any]]) -> str | None:
    """Source directory of an ESP-IDF module (absolute path), or None."""
    from ..scorers import _d_match as dm  # lazy: scorers import corpora

    name = mod["name"]
    if name.startswith("submodule-"):
        return None
    base = name[len("component-"):] if name.startswith("component-") else name
    if base in info and info[base].get("dir"):
        return info[base]["dir"]
    canon = dm.canonical(base)
    for k, v in sorted(info.items()):
        if canon and dm.canonical(k) == canon and v.get("dir"):
            return v["dir"]
    purl = mod.get("purl") or ""
    if "#" in purl:
        return IDF_ROOT + "/" + purl.split("#", 1)[1]
    return None


def _is_tool(mod: dict[str, Any]) -> bool:
    purl = (mod.get("purl") or "").lower()
    return "crosstool" in purl or mod["name"].lower().startswith("toolchain")


# ---------------------------------------------------------------- ESP-IDF

def _scope(mod: dict[str, Any], info: dict[str, dict[str, Any]]) -> str | None:
    """Archive scope of a module as a directory key below components/ ('bt/controller/lib_esp32'), or None."""
    name = mod["name"]
    if name.startswith("submodule-"):
        return _pkey(name[len("submodule-"):])
    dir_ = _idf_dir(mod, info)
    rel = _idf_rel(dir_) if dir_ else None
    if rel and rel.startswith("components/"):
        return _pkey(rel[len("components/"):])
    return None


def archive_owners(modules: list[dict[str, Any]], info: dict[str, dict[str, Any]],
                   archives: dict[str, list[str]]) -> dict[str, str]:
    """{archive path: owning module}: the module with the most specific scope that contains the archive, so a
    component's directory does not claim the archives of its own submodule. Ties go to the smaller module name."""
    scopes = {}
    for mod in modules:
        if mod["name"] == BOOTLOADER_COMPONENT:
            continue
        s = _scope(mod, info)
        if s:
            scopes[mod["name"]] = s
    owners: dict[str, str] = {}
    for a in sorted(archives):
        if not a.startswith("components/"):
            continue
        ak = _pkey(a[len("components/"):])
        best = None
        for name in sorted(scopes):
            s = scopes[name]
            if (ak == s or ak.startswith(s + "/")) and (best is None or len(s) > len(scopes[best])):
                best = name
        if best is not None:
            owners[a] = best
    return owners


def unique_symbols(owners: dict[str, str], archives: dict[str, list[str]]) -> dict[str, set[str]]:
    """{module: defined global symbols of the module's own archives that no other module's archives define}."""
    by_module: dict[str, set[str]] = {}
    for a, name in owners.items():
        by_module.setdefault(name, set()).update(archives[a])
    out: dict[str, set[str]] = {}
    for name, syms in by_module.items():
        others: set[str] = set()
        for other, s2 in by_module.items():
            if other != name:
                others |= s2
        out[name] = syms - others
    return out


def _idf_presence(item_dir: Path, truth: dict[str, Any], cus: list[str] | None,
                  elf_defs: set[str], archives: dict[str, list[str]],
                  src_defs: set[str] = frozenset()) -> dict[str, tuple[str, str]]:
    """{module name: (state, basis)} for the ELF view (headline is set by the caller).

    Prebuilt archives: a module's evidence is its UNIQUE symbols (defined in its own archives and in no other module's
    archives of this build). With T unique symbols, M of them defined in a section of the ELF:
      M == 0 (T > 0): no
      T >= K_YES:    yes when M >= K_YES; unknown for 0 < M < K_YES
      0 < T < K_YES: yes when all T are defined, otherwise unknown
      T == 0:        unknown (every symbol is shared with another module)
    """
    info = _idf_info(item_dir)
    target = json.loads((item_dir / "project_description.json").read_text(encoding="utf-8")).get("target")
    owners = archive_owners(truth["modules"], info, archives)
    uniq = unique_symbols(owners, archives)
    out: dict[str, tuple[str, str]] = {}
    for mod in truth["modules"]:
        name = mod["name"]
        if name == BOOTLOADER_COMPONENT:
            out[name] = (NO, "bootloader is a separate image, not in the application ELF")
            continue
        dir_ = _idf_dir(mod, info)
        key = _pkey(name[len("submodule-"):]) if name.startswith("submodule-") else ""
        hit = None
        if cus is not None and (dir_ or key):
            if dir_:
                hit = next((p for p in cus if p == dir_ or p.startswith(dir_ + "/")), None)
            else:
                hit = next((p for p in cus if "/components/" in p and (
                    _pkey(p.split("/components/", 1)[1]) == key
                    or _pkey(p.split("/components/", 1)[1]).startswith(key + "/"))), None)
        if hit:
            out[name] = (YES, f"CU {hit}")
            continue
        owned = [a for a, o in owners.items() if o == name]
        chips = [_chip_dirs(a) for a in owned]
        if owned and target and all(chips) and not any(target in c for c in chips):
            # the SDK links only the archives of the build's target (lib/<target>/, lib_<family>/<target>/)
            out[name] = (NO, f"its {len(owned)} archives are built for {', '.join(sorted(set().union(*chips)))}, "
                             f"not for the build's target {target}")
            continue
        if owned:
            u = uniq.get(name, set())
            t = len(u)
            m = len((u & elf_defs) - src_defs)  # a name the build's own source defines is not the archive's
            where = f"{m} of {t} unique archive symbols defined in ELF ({len(owned)} archives; K_YES={K_YES}; " \
                    f"release v5.4.5 archive)"
            if t == 0:
                out[name] = (UNKNOWN, f"0 unique archive symbols ({len(owned)} archives, all shared); {m} defined")
            elif m == 0:
                out[name] = (NO, where)
            elif t < K_YES:
                out[name] = (YES if m == t else UNKNOWN, where)
            elif m >= K_YES:
                out[name] = (YES, where)
            else:
                out[name] = (UNKNOWN, where)
            continue
        if _mod_key(name) in EMBEDDED:
            prefix, _boot, shadow = EMBEDDED[_mod_key(name)]
            defs = sorted(s for s in elf_defs if s.startswith(prefix))
            twin = next((p for p in cus or () if p.endswith(shadow)), None)
            if not defs:
                out[name] = (NO, f"no {prefix}* symbol defined in a section of the ELF")
            elif twin:
                out[name] = (NO, f"the {len(defs)} {prefix}* symbols are the look-alike's (CU {twin})")
            elif cus is None:
                out[name] = (UNKNOWN, f"{len(defs)} {prefix}* symbols; no DWARF to rule out a look-alike")
            else:
                out[name] = (YES, f"{len(defs)} {prefix}* symbols defined in a section of the ELF (e.g. {defs[0]})")
            continue
        if not dir_ and not key:
            if _is_tool(mod):
                out[name] = (NO, "build tool, not linked")
            else:
                out[name] = (UNKNOWN, "no source directory or archive in the manifest")
            continue
        if cus is None:
            out[name] = (UNKNOWN, "ELF has no DWARF; no CU evidence")
            continue
        out[name] = (NO, f"no CU under {dir_ or key}")
    # A directory-based component that holds a submodule library is present when that library is present
    # (component-bt over the C3 controller library): the parent's own archives may hold no unique symbols.
    scopes = {m["name"]: _scope(m, info) for m in truth["modules"] if m["name"] != BOOTLOADER_COMPONENT}
    for mod in truth["modules"]:
        name = mod["name"]
        sc = scopes.get(name)
        if out.get(name, (NO, ""))[0] == YES or not sc or name.startswith("submodule-"):
            continue
        for child, cs in scopes.items():
            if cs and cs.startswith(sc + "/") and out.get(child, (NO, ""))[0] == YES:
                out[name] = (YES, f"linked sub-library {child}: {out[child][1]}")
                break
    return out


def _embedded_in_bootloader(item_dir: Path, signature: bytes) -> tuple[str, str]:
    """Headline view of an EMBEDDED module the ELF lacks: the merged image also holds the bootloader, which links
    the module only in some configurations (signed apps); its bytes decide."""
    boot = item_dir / "bootloader.bin"
    if not boot.exists():
        return UNKNOWN, "not in the ELF; bootloader.bin missing"
    if signature in boot.read_bytes():
        return YES, "not in the ELF; its constant table is in bootloader.bin"
    return NO, "not in the ELF; its constant table is not in bootloader.bin"


def _bootloader_in_headline(item_dir: Path, truth: dict[str, Any]) -> tuple[str, str]:
    boot = item_dir / "bootloader.bin"
    head = item_dir / truth["headline"] if truth.get("headline") else None
    if not boot.exists() or head is None or not head.exists():
        return UNKNOWN, "bootloader.bin or headline image missing"
    if boot.read_bytes() in head.read_bytes():
        return YES, "bootloader.bin bytes occur in the headline image"
    return NO, "bootloader.bin bytes not in the headline image"


# ---------------------------------------------------------------- Zephyr

def _zephyr_files(spdx: Path) -> dict[str, list[str]]:
    """{module name: [source paths relative to the module root]} from the <module>-sources packages."""
    out: dict[str, list[str]] = {}
    cur: str | None = None
    if not spdx.exists():
        return out
    for line in spdx.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("PackageName:"):
            pkg = line.split(":", 1)[1].strip()
            cur = pkg[:-len("-sources")] if pkg.endswith("-sources") else None
            if cur is not None:
                out.setdefault(cur, [])
        elif line.startswith("FileName:") and cur is not None:
            rel = line.split(":", 1)[1].strip()
            rel = rel[2:] if rel.startswith("./") else rel
            out[cur].append(rel)
    return out


def _zephyr_presence(item_dir: Path, truth: dict[str, Any], cus: list[str] | None) -> dict[str, tuple[str, str]]:
    files = _zephyr_files(item_dir / "spdx" / "zephyr.spdx")
    owner: dict[str, list[str]] = {}
    for mod, rels in files.items():
        for r in rels:
            owner.setdefault(r, []).append(mod)
    hits: dict[str, str] = {}
    if cus is not None:
        for p in cus:
            parts = p.split("/")
            for i in range(len(parts)):
                suffix = "/".join(parts[i:])
                for mod in owner.get(suffix, []):
                    hits.setdefault(mod, p)
    out: dict[str, tuple[str, str]] = {}
    for mod in truth["modules"]:
        name = mod["name"]
        if cus is None:
            out[name] = (UNKNOWN, "ELF has no DWARF; no CU evidence")
        elif name in hits:
            out[name] = (YES, f"CU {hits[name]} is a listed source of {name}")
        elif name in files and files[name]:
            out[name] = (NO, f"no CU among its {len(files[name])} listed sources")
        else:
            out[name] = (UNKNOWN, "no source list in spdx/zephyr.spdx")
    return out


# ---------------------------------------------------------------- annotation

def _elf_path(item_dir: Path, truth: dict[str, Any]) -> Path | None:
    if not truth.get("elf"):
        return None
    p = item_dir / truth["elf"]
    return p if p.exists() else None


def presence_for(item_dir: Path, truth: dict[str, Any]) -> dict[str, Any]:
    """Annotated copy of a truth document (modules get present and presence_basis). Pure apart from reading the
    item's files."""
    elf = _elf_path(item_dir, truth)
    cus = elf_cu_paths(elf) if elf else None
    if truth["family"] == "esp-idf":
        archives = load_prebuilt(truth["version"]) if truth.get("version") else {}
        elf_defs = elf_defined_symbols(elf) if elf else set()
        roots = [c.get("dir") or "" for c in _idf_info(item_dir).values()]
        src_defs = elf_source_defined(elf, roots) if elf else set()
        view = _idf_presence(item_dir, truth, cus, elf_defs, archives, src_defs)
    else:
        view = _zephyr_presence(item_dir, truth, cus)
    boot_head = _bootloader_in_headline(item_dir, truth) if truth["family"] == "esp-idf" else None
    app = application_modules(item_dir, truth) if truth["family"] == "esp-idf" else set()
    mods = []
    for mod in truth["modules"]:
        st, basis = view.get(mod["name"], (UNKNOWN, "not evaluated"))
        head_st, head_basis = st, "same build as the ELF"
        if mod["name"] == BOOTLOADER_COMPONENT and boot_head is not None:
            head_st, head_basis = boot_head
        elif truth["family"] == "esp-idf" and _mod_key(mod["name"]) in EMBEDDED and st == NO:
            # the merged image also holds the bootloader
            head_st, head_basis = _embedded_in_bootloader(item_dir, EMBEDDED[_mod_key(mod["name"])][1])
        mod = dict(mod)
        mod.pop("role", None)
        if mod["name"] in app:
            mod["role"] = "application"
        mod["present"] = {"headline": head_st, "elf": st}
        if head_st == st and head_basis == "same build as the ELF":
            mod["presence_basis"] = f"elf: {basis}"
        else:
            mod["presence_basis"] = f"headline: {head_basis}; elf: {basis}"
        mods.append(mod)
    out = dict(truth)
    out["modules"] = mods
    out["presence"] = {"version": PRESENCE_VERSION, "dwarf": cus is not None,
                       "cu_count": len(cus) if cus else 0,
                       "prebuilt_k": K_YES if truth["family"] == "esp-idf" else None,
                       "prebuilt_source": ("release v5.4.5 archive (version 5.4.5 confirmed in the zip's "
                                           "tools/cmake/version.cmake; the zip carries no IDF commit, so the "
                                           "purl commit is not confirmed)") if truth["family"] == "esp-idf" else None,
                       "rule": ("headline = ELF except bootloader; ELF = CU under the module directory, "
                                "else archive symbols >= K (ESP-IDF), else no (CU absent) or unknown (no DWARF)")}
    return out


def annotate_item(item_dir: Path, truth: dict[str, Any]) -> dict[str, Any]:
    """Annotate the truth of one item and keep the unannotated file beside it (truth.before-presence.json).

    The original is copied only once (the first time a truth without presence is seen), so the annotation is
    idempotent; the result depends only on the truth's own fields and the item's artefacts.
    """
    tp = item_dir / "truth.json"
    before = item_dir / "truth.before-presence.json"
    if tp.exists() and not before.exists():
        cur = json.loads(tp.read_text(encoding="utf-8"))
        if "presence" not in cur:
            shutil.copyfile(tp, before)
    return presence_for(item_dir, truth)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--collect", action="store_true", help="collect prebuilt archive symbols per IDF version first")
    ap.add_argument("--from-zip", metavar="FILE", help="with --collect: read the ESP-IDF release zip FILE for each "
                    "IDF version instead of running the IDF image (the zip must be the release of that version)")
    ap.add_argument("--zip-url", help="with --from-zip: the URL the zip came from, recorded in the output")
    a = ap.parse_args()
    from . import D as corpus_d

    if a.collect:
        for v in sorted({i["version"] for i in corpus_d.idf_items()}):
            if a.from_zip:
                print("prebuilt (zip)", v, collect_from_zip(Path(a.from_zip), v, a.zip_url))
            else:
                print("prebuilt (container)", v, collect_prebuilt(v))
    corpus_d.retruth()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
