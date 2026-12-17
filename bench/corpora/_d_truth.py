"""Corpus D truth (host side; no firmbom code).

Zephyr truth: the module list of the ``west spdx`` documents in items/<id>/spdx/ (SPDX tag-value; one package per
module with its name, revision/version and purl where Zephyr gives one).
ESP-IDF truth: the component list that ``esp-idf-sbom create`` writes for the build (the SBOM file in the item
directory; CycloneDX or SPDX JSON, whichever the tool version emits).

``build_truth`` returns the truth document written as items/<id>/truth.json.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ZEPHYR_HEADLINE = ("zephyr.bin", "zephyr.hex", "zephyr.uf2", "zephyr.elf")
IDF_HEADLINE = ("merged-binary.bin",)
COMMIT = re.compile(r"^[0-9a-f]{7,40}$")


def _tv_blocks(text: str) -> list[dict[str, list[str]]]:
    """SPDX tag-value text split at blank lines; each block maps a tag to its values (repeats kept)."""
    blocks: list[dict[str, list[str]]] = []
    cur: dict[str, list[str]] = {}
    for line in text.splitlines():
        if not line.strip():
            if cur:
                blocks.append(cur)
                cur = {}
            continue
        if ":" not in line:
            continue
        tag, _, val = line.partition(":")
        cur.setdefault(tag.strip(), []).append(val.strip())
    if cur:
        blocks.append(cur)
    return blocks


def zephyr_modules(spdx_dir: Path) -> tuple[list[dict[str, Any]], str]:
    """Modules compiled into the image, from the west spdx documents.

    ``west spdx`` writes one ``<module>-sources`` package per west project (about 50), whether or not the image uses
    it; each package is followed by its ``FileName`` entries (the compiled source files of that module; FilesAnalyzed
    marks the package). A module is in the image when at least one of its files is in zephyr.spdx (the kernel target's
    sources). Returns ([{name, version, commit, purl, files, sample_path, source}], application package name); the
    application (app.spdx) is neutral, not a module.
    """
    pkgs: dict[str, dict[str, Any]] = {}
    app = ""
    for f in sorted(spdx_dir.glob("*.spdx")):
        if f.name.startswith("app"):
            for b in _tv_blocks(f.read_text(encoding="utf-8", errors="replace")):
                if b.get("PackageName"):
                    app = b["PackageName"][0]
            continue
        if f.name != "zephyr.spdx":
            continue
        cur: dict[str, Any] | None = None
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            tag, _, val = line.partition(": ")
            if tag == "PackageName":
                cur = {"pkg": val.strip(), "version": "", "commit": "", "purl": "", "files": 0, "sample": ""}
                pkgs[cur["pkg"]] = cur
            elif cur is None:
                continue
            elif tag == "PackageVersion" and not cur["version"]:
                cur["version"] = val.strip() if not COMMIT.match(val.strip()) else ""
                if COMMIT.match(val.strip()):
                    cur["commit"] = val.strip()
            elif tag == "PackageDownloadLocation" and "@" in val and not cur["commit"]:
                rev = val.rsplit("@", 1)[1].strip()
                cur["commit"] = rev if COMMIT.match(rev) else ""
            elif tag == "ExternalRef" and " purl " in val and not cur["purl"]:
                cur["purl"] = val.split()[-1]
            elif tag == "FileName":
                cur["files"] += 1
                if not cur["sample"]:
                    cur["sample"] = val.strip()
    mods = []
    for name, p in sorted(pkgs.items()):
        if not name.endswith("-sources") or p["files"] == 0:
            continue
        mods.append({"name": name[:-len("-sources")], "version": p["version"], "commit": p["commit"],
                     "purl": p["purl"], "files": p["files"], "sample_path": p["sample"],
                     "source": "zephyr.spdx"})
    return mods, app


def idf_components(item_dir: Path) -> list[dict[str, Any]]:
    """Components from the esp-idf-sbom output (CycloneDX JSON or SPDX JSON)."""
    out: list[dict[str, Any]] = []
    for f in sorted(item_dir.glob("*.json")):
        if f.name == "project_description.json":
            continue
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for c in doc.get("components", []) or []:
            out.append({"name": c.get("name", ""), "version": c.get("version", "") or "",
                        "purl": c.get("purl", ""), "source": f.name})
        for p in doc.get("packages", []) or []:
            out.append({"name": p.get("name", ""), "version": p.get("versionInfo", "") or "",
                        "purl": "", "source": f.name})
    seen: dict[str, dict[str, Any]] = {}
    for c in out:
        if c["name"] and c["name"] not in seen:
            seen[c["name"]] = c
    return sorted(seen.values(), key=lambda x: x["name"])


def _key(name: str) -> str:
    """Name used to decide whether a project name is also a module (prefixes and separators ignored)."""
    n = re.sub(r"[\s_.]+", "-", name.strip().lower())
    for p in ("component-", "submodule-"):
        if n.startswith(p):
            n = n[len(p):]
    return n


def _project_neutral(project: str, module_names: set[str]) -> list[str]:
    """A project (sample or example) name is neutral unless some truth module has the same key."""
    if not project:
        return []
    return [] if _key(project) in {_key(n) for n in module_names} else [project]


# ---- linked components (ESP-IDF) ------------------------------------------------------------------------------
#
# esp-idf-sbom lists the components of the build graph (project_description.json), not the code that the linker
# kept: every driver the IDF builds by default, the bootloader (a separate image), build tools (esptool_py) and
# the Bluetooth controller libraries of other chips. A component is linked into the app when the app ELF holds
# a compile-unit path (a ``.c``/``.cpp``/``.cc``/``.S`` source name, from the debug information) under its
# directory. Prebuilt libraries have no debug information, so for them a marker symbol of the library (in the ELF
# symbol table) decides, and the Bluetooth controller library of a chip counts only on that chip.

_CU = re.compile(rb"[\x20-\x7e]{1,240}\.(?:c|cpp|cc|S)\x00")
# canonical key pattern -> (chips the library is built for, or None for any; marker symbols, a trailing "*" is a
# prefix). The key is the module name without component-/submodule- and with _ . and space as "-".
PREBUILT_MARKERS: list[tuple[str, tuple[str, ...] | None, tuple[str, ...]]] = [
    (r"bt-controller/lib-esp32", ("esp32",), ("esp_bt_controller_init", "btdm_controller_init")),
    (r"bt-controller/lib-esp32c3-family", ("esp32c3", "esp32s3"), ("esp_bt_controller_init", "btdm_controller_init")),
    (r"bt-controller/lib-esp32c2/.*", ("esp32c2",), ("esp_bt_controller_init",)),
    (r"bt-controller/lib-esp32c5/.*", ("esp32c5",), ("esp_bt_controller_init",)),
    (r"bt-controller/lib-esp32c6/.*", ("esp32c6", "esp32c61"), ("esp_bt_controller_init",)),
    (r"bt-controller/lib-esp32h2/.*", ("esp32h2",), ("esp_bt_controller_init",)),
    (r"bt-esp-ble-mesh/lib/lib", None, ("bt_mesh_*",)),
    (r"esp-wifi-lib", None, ("ieee80211_*",)),
    (r"esp-phy-lib", None, ("register_chipv7_phy", "phy_wakeup_init*")),
    (r"esp-coex-lib", None, ("coex_init", "coex_pre_init*")),
    (r"openthread-lib", None, ("otInstance*",)),
    # micro-ecc's uECC_* names (beware: tinycrypt, which NimBLE links, defines the same names; _d_presence.EMBEDDED
    # tells them apart by tinycrypt's ecc.c compile unit, and its presence is what the scorer reads)
    (r"micro-ecc", None, ("uECC_*",)),
]
ALWAYS_LINKED = {"esp-idf"}  # the framework itself (its version is what the whole image is built from)


def _mkey(name: str) -> str:
    n = re.sub(r"[\s_.]+", "-", name.strip().lower())
    for p in ("component-", "submodule-"):
        if n.startswith(p):
            return n[len(p):]
    return n


def compile_units(elf: bytes) -> set[str]:
    return {m[:-1].decode("latin1").replace("\\", "/") for m in _CU.findall(elf)}


def _marker_hit(elf: bytes, marker: str) -> bool:
    if marker.endswith("*"):
        return b"\x00" + marker[:-1].encode() in elf
    return b"\x00" + marker.encode() + b"\x00" in elf


def _path_tokens(module: dict[str, Any]) -> list[str]:
    """Directory fragments that a compile-unit path of the module contains."""
    name, purl = module.get("name", ""), module.get("purl", "") or ""
    if "#" in purl:
        return ["/" + purl.split("#", 1)[1].strip("/") + "/"]
    if name.startswith("submodule-") and "-" in name[len("submodule-"):]:
        comp, rest = name[len("submodule-"):].split("-", 1)
        return [f"/components/{comp}/{rest.strip('/')}/"]
    m = re.match(r"^pkg:github/[^/]+/([^@/#?]+)", purl)
    if m:
        repo = m.group(1).lower()
        out = [f"/{repo}/"]
        if repo.startswith("esp-") and len(repo) > 4:
            out.append(f"/{repo[4:]}/")
        return out
    return []


def idf_module_linked(module: dict[str, Any], elf: bytes, cus: set[str], target: str) -> bool | None:
    """Whether an esp-idf-sbom component is linked into the app ELF; None when the rules cannot tell (kept)."""
    key = _mkey(module.get("name", ""))
    if key in ALWAYS_LINKED:
        return True
    for pat, chips, markers in PREBUILT_MARKERS:
        if re.fullmatch(pat, key):
            if chips is not None and target not in chips:
                return False
            return any(_marker_hit(elf, mk) for mk in markers)
    tokens = _path_tokens(module)
    if not tokens:
        return None
    return any(t in cu for cu in cus for t in tokens)


def linked_flags(truth: dict[str, Any], item_dir: Path) -> dict[str, bool | None]:
    """module name -> linked into the item's ELF (ESP-IDF items; other families -> {} : their truth is already
    the compiled modules). Reads only the item's own ELF."""
    if truth.get("family") != "esp-idf" or not truth.get("elf") or not (item_dir / truth["elf"]).exists():
        return {}
    elf = (item_dir / truth["elf"]).read_bytes()
    cus = compile_units(elf)
    return {m["name"]: idf_module_linked(m, elf, cus, truth.get("target", "")) for m in truth["modules"]}


def _first(item_dir: Path, names: tuple[str, ...]) -> str:
    for n in names:
        if (item_dir / n).exists():
            return n
    return ""


def build_truth(kind: str, item: str, item_dir: Path, rec: dict[str, Any]) -> dict[str, Any]:
    if kind == "zephyr":
        headline = _first(item_dir, ZEPHYR_HEADLINE)
        mods, app = zephyr_modules(item_dir / "spdx")
        elf = "zephyr.elf" if (item_dir / "zephyr.elf").exists() else ""
        # the application (the sample's own code) is neutral: firmbom may report it under the sample's name; a sample
        # whose name is also a module (littlefs) is not neutral, so that module stays scored
        sample_name = (rec.get("sample", "").rstrip("/").split("/")[-1]) or ""
        app_neutral = _project_neutral(sample_name, {m["name"] for m in mods})
        return {"corpus": "D", "item": item, "family": rec.get("family", "zephyr"), "version": rec.get("version", ""),
                "board": rec.get("board", ""), "sample": rec.get("sample", ""), "headline": headline, "elf": elf,
                "modules": mods,
                "neutral": app_neutral,
                "application_package": app,
                "truth_rule": ("modules = the packages of the west spdx documents (Zephyr's SBOM init, build and "
                               "spdx run per item); version from the package's version or its git revision; "
                               "the application package is neutral"),
                "source": "west spdx (zephyr.spdx, app.spdx, modules)"}
    headline = _first(item_dir, IDF_HEADLINE)
    comps = idf_components(item_dir)
    elf = next((p.name for p in sorted(item_dir.glob("*.elf"))), "")
    # the project itself (its ELF name, e.g. wifi_station, https_request) is neutral, like a Zephyr sample
    project_neutral = _project_neutral(Path(elf).stem if elf else "", {c["name"] for c in comps})
    doc = {"corpus": "D", "item": item, "family": "esp-idf", "version": "5.4.5", "target": rec.get("target", ""),
           "example": rec.get("example", ""), "headline": headline, "elf": elf,
           "modules": [{"name": c["name"], "version": c["version"], "commit": "", "purl": c["purl"],
                        "source": c["source"]} for c in comps],
           "neutral": project_neutral,
           "truth_rule": ("modules = the components of esp-idf-sbom on the build's project_description.json; "
                          "linked = the component has a compile unit under its directory in the app ELF, or a "
                          "marker symbol for a prebuilt library (_d_truth.idf_module_linked)"),
           "source": "esp-idf-sbom 1.5.0"}
    flags = linked_flags(doc, item_dir)
    for m in doc["modules"]:
        m["linked"] = flags.get(m["name"])
    return doc
