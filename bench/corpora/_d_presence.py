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
     least ``PREBUILT_K`` of those symbols are defined in the item's ELF symbol table. Archive evidence reads the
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
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .. import common

CORPUS = "D"
BENCH = Path(__file__).resolve().parent.parent
IDF_ROOT = "/opt/esp/idf"
PRESENCE_VERSION = 1
# An archive module needs at least this many of its archives' defined global function symbols defined in the ELF symbol
# table. Measured on the 5 tuning ESP-IDF items (release v5.4.5 zip): archives not linked matched 0 to 6 symbols, with
# one 26 (the ESP32 BT library against a C3 image, a name overlap with a sibling library); archives linked matched 57
# and up (lowest real: esp_coex on ESP32 BLE). 30 lies in the gap.
PREBUILT_K = 30
BOOTLOADER_COMPONENT = "component-bootloader"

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
    from elftools.elf.elffile import ELFFile

    with elf.open("rb") as f:
        e = ELFFile(f)
        sec = e.get_section_by_name(".symtab")
        if sec is None:
            return set()
        return {s.name for s in sec.iter_symbols() if s.name and s["st_shndx"] != "SHN_UNDEF"}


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

def _idf_presence(item_dir: Path, truth: dict[str, Any], cus: list[str] | None,
                  elf_defs: set[str], archives: dict[str, list[str]]) -> dict[str, tuple[str, str]]:
    """{module name: (state, basis)} for the ELF view (headline is set by the caller)."""
    info = _idf_info(item_dir)
    out: dict[str, tuple[str, str]] = {}
    for mod in truth["modules"]:
        name = mod["name"]
        if name == BOOTLOADER_COMPONENT:
            out[name] = (NO, "bootloader is a separate image, not in the application ELF")
            continue
        dir_ = _idf_dir(mod, info)
        key = _pkey(name[len("submodule-"):]) if name.startswith("submodule-") else ""
        if dir_:
            rel = _idf_rel(dir_)
            arch = [a for a in archives if rel and a.startswith(rel + "/")]
        elif key:
            arch = [a for a in archives if a.startswith("components/") and (
                _pkey(a[len("components/"):]) == key or _pkey(a[len("components/"):]).startswith(key + "/"))]
        else:
            arch = []
        syms: set[str] = set()
        for a in arch:
            syms.update(archives[a])
        matched = len(syms & elf_defs)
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
        if arch and matched >= PREBUILT_K:
            out[name] = (YES, f"{matched} archive symbols defined in ELF ({len(arch)} archives; release v5.4.5 archive)")
            continue
        if (key and not dir_) and arch:
            out[name] = (NO, f"archive symbols defined in ELF {matched} < {PREBUILT_K} ({len(arch)} archives)")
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
        where = dir_ or key
        extra = f"; {matched} archive symbols < {PREBUILT_K}" if arch else ""
        out[name] = (NO, f"no CU under {where}{extra}")
    return out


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
        view = _idf_presence(item_dir, truth, cus, elf_defs, archives)
    else:
        view = _zephyr_presence(item_dir, truth, cus)
    boot_head = _bootloader_in_headline(item_dir, truth) if truth["family"] == "esp-idf" else None
    mods = []
    for mod in truth["modules"]:
        st, basis = view.get(mod["name"], (UNKNOWN, "not evaluated"))
        head_st, head_basis = st, "same build as the ELF"
        if mod["name"] == BOOTLOADER_COMPONENT and boot_head is not None:
            head_st, head_basis = boot_head
        mod = dict(mod)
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
                       "prebuilt_k": PREBUILT_K if truth["family"] == "esp-idf" else None,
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
