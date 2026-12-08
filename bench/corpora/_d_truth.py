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
    return {"corpus": "D", "item": item, "family": "esp-idf", "version": "5.4.5", "target": rec.get("target", ""),
            "example": rec.get("example", ""), "headline": headline, "elf": elf,
            "modules": [{"name": c["name"], "version": c["version"], "commit": "", "purl": c["purl"],
                         "source": c["source"]} for c in comps],
            "neutral": project_neutral,
            "truth_rule": "modules = the components of esp-idf-sbom on the build's project_description.json",
            "source": "esp-idf-sbom 1.5.0"}
