"""Compare an SBOM against a reference SBOM (CycloneDX or SPDX JSON): recall, version agreement, extras."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from .compose.compose import ALIASES, _base, upstream_version, versions_agree


def _walk_cdx(cs: Iterable[dict]) -> Iterable[dict]:
    for c in cs or []:
        yield c
        yield from _walk_cdx(c.get("components", []))


def load_components(path: Path) -> list[dict[str, Any]]:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    if d.get("bomFormat") == "CycloneDX":
        for c in _walk_cdx(d.get("components", [])):
            props = {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}
            out.append({"name": c.get("name") or "", "version": c.get("version"), "purl": c.get("purl"),
                        "cpe": c.get("cpe"), "type": c.get("type"),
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


def _cpe_version(c: dict[str, Any]) -> str | None:
    if c.get("cpe"):
        parts = c["cpe"].split(":")
        if len(parts) > 5 and parts[5] not in ("*", "-", ""):
            return parts[5]
    return None


def compare(truth_path: Path, ours_path: Path) -> dict[str, Any]:
    truth = [c for c in load_components(truth_path) if (c.get("type") or "").lower() not in ("file", "data")]
    ours = load_components(ours_path)
    index: dict[str, list[int]] = {}
    for i, c in enumerate(ours):
        for k in keys(c):
            index.setdefault(k, []).append(i)
    rows = []
    used: set[int] = set()
    for t in truth:
        cand = sorted({i for k in keys(t) for i in index.get(k, [])})
        tv = t.get("version")
        best = None
        for i in cand:
            o = ours[i]
            ov = [v for v in (o.get("version"), _cpe_version(o)) if v]
            vmatch = bool(tv) and any(versions_agree(upstream_version(tv), upstream_version(v)) for v in ov)
            score = 2 if vmatch else 1
            if best is None or score > best[0]:
                best = (score, i, vmatch)
        if best:
            used.add(best[1])
        rows.append({"truth": f"{t['name']} {tv or ''}".strip(), "found": bool(best),
                     "version_match": bool(best and best[2]), "version_known": bool(tv),
                     "ours": (f"{ours[best[1]]['name']} {ours[best[1]].get('version') or ''}".strip() if best else None)})
    found = sum(r["found"] for r in rows)
    vk = [r for r in rows if r["version_known"] and r["found"]]
    extras = [f"{ours[i]['name']} {ours[i].get('version') or ''}".strip() for i in range(len(ours)) if i not in used]
    return {
        "truth_components": len(truth), "our_components": len(ours),
        "recall": round(found / len(truth), 3) if truth else None,
        "version_accuracy_of_found": round(sum(r["version_match"] for r in vk) / len(vk), 3) if vk else None,
        "missed": [r["truth"] for r in rows if not r["found"]],
        "version_mismatch": [f"{r['truth']} -> {r['ours']}" for r in vk if not r["version_match"]],
        "extras": extras,
    }
