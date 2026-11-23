"""Known-file database: the SHA-256 of a shipped binary -> the distribution package that installs it.

Many binaries carry no release of their own (libX11, libkrb5, libpam: nothing in the file says which
version it is). A package database does say it, for the exact bytes it installed, and so does a package
file (.deb, .rpm, .ipk) for the bytes of its payload. ``build`` learns those pairs from a scan of an image
that has its package database, or of a directory of package files; ``candidates`` gives the same identity to
the same bytes in an image that has none (a product image stripped of /var/lib/dpkg, a file copied out
of its distribution). The match is on content alone, so it is exact or absent: a rebuilt or patched
binary has another hash and is left to the other detectors.

The database is a JSON document (``firmbom-known-files/1``): ``files`` maps a hex SHA-256 to
``{name, version, type, namespace, source}``. A hash that two different packages install (an identical
helper shipped twice) is recorded as ambiguous and never used.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from .model import ORIGIN_OSS, Candidate, Evidence

FORMAT = "firmbom-known-files/1"
# package managers whose records name the package and version that own a file
PACKAGE_TYPES = frozenset({"deb", "rpm", "opkg", "apk", "alpm", "ebuild", "conda"})
# what is worth remembering: code, not configuration or documentation (those repeat across releases)
CODE_FORMATS = frozenset({"elf", "pe", "mz", "macho", "macho-fat", "dex", "java-class", "jar", "ar"})
MIN_SIZE = 256
AMBIGUOUS = "ambiguous"


def empty() -> dict[str, Any]:
    return {"format": FORMAT, "files": {}}


def _entry(comp) -> dict[str, str] | None:
    purl = comp.purl or ""
    if not purl.startswith("pkg:") or not comp.version:
        return None
    ptype = purl[4:].split("/", 1)[0]
    if ptype not in PACKAGE_TYPES or not any(e.method.startswith(("package-db", "package-file:"))
                                             for e in comp.evidence):
        return None
    rest = purl[4:].split("@", 1)[0].split("/")
    entry = {"name": comp.name, "version": comp.version, "type": ptype}
    if len(rest) == 3:
        entry["namespace"] = rest[1]
    src = comp.properties.get("firmbom:source_package")
    if src:
        entry["source"] = src
    return entry


def build(result, db: dict[str, Any] | None = None) -> dict[str, Any]:
    """Add the package-owned code files of a scan to ``db`` (a new database when None)."""
    db = db if db is not None else empty()
    files: dict[str, Any] = db["files"]
    nodes = {n.path: n for n in result.tree.nodes if n.kind == "file"}
    for comp in sorted(result.components, key=lambda c: (c.name, c.version or "", c.bom_ref)):
        entry = _entry(comp)
        if entry is None:
            continue
        for path in sorted(comp.files):
            n = nodes.get(path)
            if n is None or not n.sha256 or n.fmt not in CODE_FORMATS or (n.size or 0) < MIN_SIZE:
                continue
            have = files.get(n.sha256)
            if have is None:
                files[n.sha256] = entry
            elif have != entry and have != AMBIGUOUS and (have["name"], have["version"]) != (entry["name"], entry["version"]):
                files[n.sha256] = AMBIGUOUS
    return db


def save(path: Path, db: dict[str, Any]) -> None:
    doc = {"format": FORMAT, "files": {k: db["files"][k] for k in sorted(db["files"])}}
    Path(path).write_text(json.dumps(doc, indent=0, sort_keys=True), encoding="utf-8", newline="\n")


def load(path: Path) -> dict[str, Any]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("files"), dict):
        raise ValueError(f"{path}: not a {FORMAT} document")
    return doc


def candidates(nodes: Iterable, db: dict[str, Any]) -> list[Candidate]:
    """Owning candidates for the files whose content the database knows."""
    files = db["files"]
    groups: dict[tuple, tuple[dict, list]] = {}
    for n in nodes:
        entry = files.get(n.sha256) if n.sha256 else None
        if not isinstance(entry, dict):
            continue
        key = (entry["type"], entry.get("namespace") or "", entry["name"], entry["version"])
        groups.setdefault(key, (entry, []))[1].append(n)
    out: list[Candidate] = []
    for key in sorted(groups):
        entry, found = groups[key]
        found.sort(key=lambda n: n.path)
        props = {"firmbom:identity_basis": "known-file hash"}
        if entry.get("source"):
            props["firmbom:source_package"] = entry["source"]
        out.append(Candidate(
            name=entry["name"], version=entry["version"], type="library", origin=ORIGIN_OSS,
            purl_type=entry["type"], namespace=entry.get("namespace") or None,
            files=[n.path for n in found], owns_files=True,
            group_key=f"known:{entry['type']}:{entry.get('namespace') or ''}:{entry['name']}",
            evidence=[Evidence("known-file", "file content recorded for this package in the known-file database",
                               n.path, f"sha256:{n.sha256}", 0.9) for n in found[:5]],
            properties=props))
    return out
