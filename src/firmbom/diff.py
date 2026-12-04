"""What changed between two releases of a firmware: components added, removed and changed version, and the
vulnerabilities each change brings in or fixes. Inputs are firmbom scan.json files (with or without matched
vulnerabilities), CycloneDX JSON or SPDX 2 JSON documents."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .vulns.versions import cmp_generic
from .vulns.vex import suppressed


def _key(c: dict) -> str:
    """A component's identity across releases: its package type and name (purl without version), else its name."""
    purl = c.get("purl") or ""
    m = re.match(r"^pkg:([^/]+)/([^@?#]+)", purl)
    if m:
        return f"{m.group(1)}/{m.group(2).lower()}"
    return f"name/{(c.get('name') or '').lower()}"


def load(path: Path) -> tuple[list[dict], list[dict]]:
    """(components, vulnerability findings) of a scan.json, CycloneDX or SPDX document, in scan.json's shape."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(doc, dict) and str(doc.get("spdxVersion", "")).startswith("SPDX-2"):
        from .sbomio import read
        return read(Path(path))["components"], []  # SPDX 2 has no vulnerability section
    if doc.get("bomFormat") == "CycloneDX":
        comps: list[dict] = []

        def walk(cs):
            for c in cs or []:
                comps.append({"bom_ref": c.get("bom-ref"), "name": c.get("name"), "version": c.get("version"),
                              "purl": c.get("purl"), "type": c.get("type")})
                walk(c.get("components"))
        walk(doc.get("components"))
        by_ref = {c["bom_ref"]: c for c in comps}
        finds = []
        for v in doc.get("vulnerabilities") or []:
            sev = next((r.get("severity") for r in v.get("ratings") or [] if r.get("severity")), None)
            score = next((r.get("score") for r in v.get("ratings") or [] if r.get("score") is not None), None)
            na = bool((v.get("analysis") or {}).get("state"))
            for a in v.get("affects") or []:
                c = by_ref.get(a.get("ref"))
                if c is not None:
                    finds.append({"id": v.get("id"), "component": c["bom_ref"], "name": c["name"],
                                  "version": c.get("version"), "severity": sev, "score": score,
                                  **({"analysis": v["analysis"]} if na else {})})
        return comps, finds
    comps = doc.get("components") or []
    finds = []
    for f in (doc.get("vulnerabilities") or {}).get("findings") or []:
        for ref in f.get("affects") or [f.get("component")]:
            finds.append({**f, "component": ref})
    return comps, finds


def diff(old_path: Path, new_path: Path) -> dict[str, Any]:
    old_c, old_f = load(old_path)
    new_c, new_f = load(new_path)

    def group(cs):
        out: dict[str, dict] = {}
        for c in cs:
            if c.get("type") in ("firmware", "cryptographic-asset"):
                continue
            g = out.setdefault(_key(c), {"name": c.get("name"), "versions": set()})
            if c.get("version"):
                g["versions"].add(str(c["version"]))
        return out

    a, b = group(old_c), group(new_c)
    added = [{"name": b[k]["name"], "key": k, "versions": sorted(b[k]["versions"])} for k in sorted(set(b) - set(a))]
    removed = [{"name": a[k]["name"], "key": k, "versions": sorted(a[k]["versions"])} for k in sorted(set(a) - set(b))]
    changed = []
    for k in sorted(set(a) & set(b)):
        va, vb = a[k]["versions"], b[k]["versions"]
        if va == vb:
            continue
        direction = "changed"
        if len(va) == 1 and len(vb) == 1:
            c = cmp_generic(next(iter(vb)), next(iter(va)))
            direction = "upgraded" if c > 0 else "downgraded" if c < 0 else "changed"
        changed.append({"name": b[k]["name"], "key": k, "from": sorted(va), "to": sorted(vb), "direction": direction})

    ref_key_old = {c.get("bom_ref"): _key(c) for c in old_c}
    ref_key_new = {c.get("bom_ref"): _key(c) for c in new_c}

    def vset(finds, keys):
        out: dict[tuple[str, str], dict] = {}
        for f in finds:
            if suppressed(f):
                continue  # not affected
            k = keys.get(f.get("component"), f"name/{(f.get('name') or '').lower()}")
            out.setdefault((f["id"], k), f)
        return out

    va_, vb_ = vset(old_f, ref_key_old), vset(new_f, ref_key_new)
    sevkey = lambda f: (-(f.get("score") or 0), f["id"])  # noqa: E731
    introduced = sorted(({"id": i, "key": k, "name": f.get("name"), "version": f.get("version"),
                          "severity": f.get("severity"), "score": f.get("score"), "kev": f.get("kev", False)}
                         for (i, k), f in vb_.items() if (i, k) not in va_), key=sevkey)
    fixed = sorted(({"id": i, "key": k, "name": f.get("name"), "version": f.get("version"),
                     "severity": f.get("severity"), "score": f.get("score")}
                    for (i, k), f in va_.items() if (i, k) not in vb_), key=sevkey)
    with_vulns = bool(old_f or new_f)
    summary = {"components_old": len(a), "components_new": len(b), "added": len(added), "removed": len(removed),
               "changed": len(changed), "upgraded": sum(1 for c in changed if c["direction"] == "upgraded"),
               "downgraded": sum(1 for c in changed if c["direction"] == "downgraded")}
    if with_vulns:
        summary.update({"vulnerabilities_old": len({i for i, _k in va_}), "vulnerabilities_new": len({i for i, _k in vb_}),
                        "introduced": len(introduced), "fixed": len(fixed)})
    return {"summary": summary, "added": added, "removed": removed, "changed": changed,
            **({"vulnerabilities_introduced": introduced, "vulnerabilities_fixed": fixed} if with_vulns else {})}


def to_markdown(r: dict[str, Any], old_name: str, new_name: str, limit: int = 200) -> str:
    s = r["summary"]
    lines = [f"# {old_name} → {new_name}", "",
             f"Components: {s['components_old']} → {s['components_new']} ({s['added']} added, {s['removed']} removed, "
             f"{s['changed']} changed: {s['upgraded']} upgraded, {s['downgraded']} downgraded)"]
    if "introduced" in s:
        lines.append(f"Vulnerabilities: {s['vulnerabilities_old']} → {s['vulnerabilities_new']} "
                     f"({s['introduced']} introduced, {s['fixed']} fixed)")

    def section(title, rows, fmt):
        if rows:
            lines.extend(["", f"## {title} ({len(rows)})", ""])
            lines.extend(fmt(x) for x in rows[:limit])
            if len(rows) > limit:
                lines.append(f"- … {len(rows) - limit} more")
    section("Downgraded", [c for c in r["changed"] if c["direction"] == "downgraded"],
            lambda c: f"- {c['name']}: {', '.join(c['from'])} → {', '.join(c['to'])}")
    section("Vulnerabilities introduced", r.get("vulnerabilities_introduced") or [],
            lambda v: f"- {v['id']} ({v.get('severity') or '?'}{', KEV' if v.get('kev') else ''}) in {v['name']} {v.get('version') or ''}")
    section("Vulnerabilities fixed", r.get("vulnerabilities_fixed") or [],
            lambda v: f"- {v['id']} ({v.get('severity') or '?'}) in {v['name']} {v.get('version') or ''}")
    section("Added", r["added"], lambda c: f"- {c['name']} {', '.join(c['versions'])}".rstrip())
    section("Removed", r["removed"], lambda c: f"- {c['name']} {', '.join(c['versions'])}".rstrip())
    section("Changed version", [c for c in r["changed"] if c["direction"] != "downgraded"],
            lambda c: f"- {c['name']}: {', '.join(c['from']) or '(none)'} → {', '.join(c['to']) or '(none)'}")
    return "\n".join(lines) + "\n"
