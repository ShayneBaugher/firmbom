"""Compare an SBOM against a reference SBOM (CycloneDX or SPDX JSON): recall, version agreement, extras."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from .compose.compose import ALIASES, _base
from .package_identity import package_identity


def _walk_cdx(cs: Iterable[dict]) -> Iterable[dict]:
    for c in cs or []:
        yield c
        yield from _walk_cdx(c.get("components", []))


def load_components(path: Path) -> list[dict[str, Any]]:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(d, dict):
        raise ValueError(f"{path}: expected an SBOM object")
    out = []
    if d.get("bomFormat") == "CycloneDX":
        for c in _walk_cdx(d.get("components", [])):
            props = {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}
            out.append({"name": c.get("name") or "", "version": c.get("version"), "purl": c.get("purl"),
                        "cpe": c.get("cpe"), "type": c.get("type"), "image": props.get("firmbom:image"),
                        "alt": [v for k, v in props.items() if k in ("firmbom:source_package",) and v]
                        + [v for v in (props.get("firmbom:also_seen_as") or "").split(", ") if v],
                        "files": [o.get("location") for o in (c.get("evidence") or {}).get("occurrences", [])]})
    elif d.get("spdxVersion"):
        for p in d.get("packages", []):
            purl = cpe = None
            for r in p.get("externalRefs", []):
                if r.get("referenceType") == "purl":
                    purl = r.get("referenceLocator")
                elif r.get("referenceType", "").startswith("cpe"):
                    cpe = r.get("referenceLocator")
            out.append({"name": p.get("name") or "", "version": p.get("versionInfo"), "purl": purl, "cpe": cpe,
                        "type": p.get("primaryPackagePurpose"), "files": []})
    else:
        raise ValueError(f"{path}: expected CycloneDX or SPDX JSON")
    return out


def keys(c: dict[str, Any]) -> set[str]:
    ks = set()
    n = c["name"]
    ks.add(_base(n))
    first = re.split(r"[\s(/]", n.strip(), maxsplit=1)[0]
    if first:
        ks.add(_base(first))
    if c.get("purl"):
        m = re.match(r"pkg:[^/]+/(?:.*/)?([^@?#]+)", c["purl"])
        if m:
            ks.add(_base(m.group(1)))
    if c.get("cpe"):
        parts = c["cpe"].split(":")
        if len(parts) > 4:
            ks.add(_base(parts[4]))
    for a in c.get("alt") or []:
        ks.add(_base(a))
    for canon, al in ALIASES.items():
        if ks & (al | {_base(canon)}):
            ks.add(_base(canon))
    ks.discard("")
    return ks


def compare(truth_path: Path, ours_path: Path) -> dict[str, Any]:
    truth = [c for c in load_components(truth_path) if (c.get("type") or "").lower() not in ("file", "data")]
    ours = load_components(ours_path)
    by_image = any(c.get("image") for c in truth) and any(c.get("image") for c in ours)

    def identity(c: dict):
        package = package_identity(c.get("purl"))
        return (c.get("image") if by_image else None, package) if package else None

    identities: dict[tuple, list[int]] = {}
    names: dict[str, list[int]] = {}
    for i, component in enumerate(ours):
        package = identity(component)
        if package:
            identities.setdefault(package, []).append(i)
        for key in keys(component):
            names.setdefault(key, []).append(i)

    matches: dict[int, int] = {}
    used: set[int] = set()
    for exact_version in (True, False):
        for j, component in enumerate(truth):
            if j in matches:
                continue
            candidates = identities.get(identity(component), ())
            for i in candidates:
                if i not in used and (not exact_version or component.get("version") == ours[i].get("version")):
                    matches[j] = i
                    used.add(i)
                    break

    for j, component in enumerate(truth):
        if j in matches:
            continue
        package = identity(component)
        candidates = {i for key in keys(component) for i in names.get(key, ()) if i not in used
                      and (not package or not identity(ours[i]))
                      and (not by_image or component.get("image") == ours[i].get("image"))}
        same_version = {i for i in candidates if component.get("version") == ours[i].get("version")}
        candidates = same_version or candidates
        if len(candidates) == 1:
            i = candidates.pop()
            matches[j] = i
            used.add(i)

    rows = []
    for j, t in enumerate(truth):
        tv = t.get("version")
        i = matches.get(j)
        o = ours[i] if i is not None else None
        rows.append({"image": t.get("image"), "truth": f"{t['name']} {tv or ''}".strip(), "found": o is not None,
                     "version_match": bool(o and tv and tv == o.get("version")), "version_known": bool(tv),
                     "ours": (f"{o['name']} {o.get('version') or ''}".strip() if o else None)})
    extras = [c for i, c in enumerate(ours) if i not in used]
    result = _metrics(rows, extras, len(ours))
    if by_image:
        labels = {c.get("image") or "." for c in truth + ours}
        result["images"] = {
            label: _metrics([r for r in rows if (r["image"] or ".") == label],
                            [c for c in extras if (c.get("image") or ".") == label],
                            sum(1 for c in ours if (c.get("image") or ".") == label))
            for label in sorted(labels)
        }
    return result


def _metrics(rows: list[dict], extras: list[dict], our_count: int) -> dict[str, Any]:
    found = sum(r["found"] for r in rows)
    versioned = [r for r in rows if r["version_known"] and r["found"]]
    return {
        "truth_components": len(rows), "our_components": our_count,
        "recall": round(found / len(rows), 3) if rows else None,
        "version_accuracy_of_found": round(sum(r["version_match"] for r in versioned) / len(versioned), 3)
        if versioned else None,
        "missed": [r["truth"] for r in rows if not r["found"]],
        "version_mismatch": [f"{r['truth']} -> {r['ours']}" for r in versioned if not r["version_match"]],
        "extras": [f"{c['name']} {c.get('version') or ''}".strip() for c in extras],
    }
