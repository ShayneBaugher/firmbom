"""What changed between two releases of a firmware: components added, removed and changed version, and the
vulnerabilities each change brings in or fixes. Inputs are firmbom scan.json files (with or without matched
vulnerabilities), CycloneDX JSON or SPDX 2 JSON documents."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .package_identity import package_identity
from .vulns.versions import cmp_generic
from .vulns.vex import suppressed


def _key(c: dict) -> str:
    """A component's identity across releases: its package type and name (purl without version), else its name."""
    identity = package_identity(c.get("purl"))
    key = identity[0] + "/" + "/".join(identity[1]) if identity else f"name/{(c.get('name') or '').lower()}"
    return f"{c['image']}/{key}" if c.get("image") else key


def load(path: Path) -> tuple[list[dict], list[dict], dict | None]:
    """Load components, findings, and any assessment provenance from a release report."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(doc, dict) and str(doc.get("spdxVersion", "")).startswith("SPDX-2"):
        from .sbomio import read
        return read(Path(path))["components"], [], None  # SPDX 2 has no vulnerability section
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: expected an SBOM object")
    if doc.get("bomFormat") == "CycloneDX":
        comps: list[dict] = []

        def walk(cs):
            for c in cs or []:
                props = {p.get("name"): p.get("value") for p in c.get("properties") or []}
                comps.append({"bom_ref": c.get("bom-ref"), "name": c.get("name"), "version": c.get("version"),
                              "purl": c.get("purl"), "type": c.get("type"),
                              "image": props.get("firmbom:image")})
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
                    status = {x.get("status") for x in a.get("versions") or []}
                    if status == {"unaffected"}:
                        continue
                    finds.append({"id": v.get("id"), "component": c["bom_ref"], "name": c["name"],
                                  "version": c.get("version"), "severity": sev, "score": score,
                                  **({"analysis": v["analysis"]} if na else {})})
        assessment = None
        if isinstance(doc.get("vulnerabilities"), list):
            props = {p.get("name"): p.get("value") for p in (doc.get("metadata") or {}).get("properties", [])}
            provenance = props.get("firmbom:scan:vulnerability_database")
            assessment = {"database": json.loads(provenance)} if provenance else {}
            if int(props.get("firmbom:scan:coverage.unextracted_containers", "0")):
                assessment["partial"] = True
        return comps, finds, assessment
    if doc.get("bomFormat") or doc.get("spdxVersion") or not isinstance(doc.get("components"), list):
        raise ValueError(f"{path}: expected firmbom scan.json or CycloneDX JSON")
    comps = [{**c, "image": (c.get("properties") or {}).get("firmbom:image")} for c in doc["components"]]
    finds = []
    for f in (doc.get("vulnerabilities") or {}).get("findings") or []:
        for ref in f.get("affects") or [f.get("component")]:
            finds.append({**f, "component": ref})
    assessment = doc.get("vulnerabilities")
    return comps, finds, ({"database": assessment.get("database", {}),
                           "partial": bool(doc.get("unextracted") or doc.get("limits_hit")
                                           or any(i.get("status") != "complete" for i in doc.get("images", [])))}
                          if isinstance(assessment, dict) else None)


def diff(old_path: Path, new_path: Path) -> dict[str, Any]:
    old_c, old_f, old_assessment = load(old_path)
    new_c, new_f, new_assessment = load(new_path)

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
    no_longer_reported = sorted(({"id": i, "key": k, "name": f.get("name"), "version": f.get("version"),
                     "severity": f.get("severity"), "score": f.get("score"), "fixed_in": f.get("fixed")}
                    for (i, k), f in va_.items() if (i, k) not in vb_), key=sevkey)
    with_vulns = old_assessment is not None and new_assessment is not None
    summary = {"components_old": len(a), "components_new": len(b), "added": len(added), "removed": len(removed),
               "changed": len(changed), "upgraded": sum(1 for c in changed if c["direction"] == "upgraded"),
               "downgraded": sum(1 for c in changed if c["direction"] == "downgraded")}
    comparable = with_vulns and not (old_assessment.get("partial") or new_assessment.get("partial"))
    comparable = comparable and old_assessment.get("database") == new_assessment.get("database")

    def confirmed(f):
        if not comparable:
            return False
        key = f["key"]
        if key not in b:
            return True
        versions = b[key]["versions"]
        return bool(f["fixed_in"] and len(versions) == 1
                    and cmp_generic(next(iter(versions)), f["fixed_in"]) >= 0
                    and versions.isdisjoint(a[key]["versions"]))

    fixed = [f for f in no_longer_reported if confirmed(f)]
    disappeared = [f for f in no_longer_reported if f not in fixed]
    if with_vulns:
        summary.update({"vulnerabilities_old": len({i for i, _k in va_}), "vulnerabilities_new": len({i for i, _k in vb_}),
                        "introduced": len(introduced), "fixed": len(fixed), "no_longer_reported": len(disappeared)})
    return {"summary": summary, "added": added, "removed": removed, "changed": changed,
            "vulnerability_assessments": {"old": old_assessment, "new": new_assessment},
            **({"vulnerabilities_introduced": introduced, "vulnerabilities_fixed": fixed,
                "vulnerabilities_no_longer_reported": disappeared} if with_vulns else {})}


def to_markdown(r: dict[str, Any], old_name: str, new_name: str, limit: int = 200) -> str:
    s = r["summary"]
    lines = [f"# {old_name} → {new_name}", "",
             f"Components: {s['components_old']} → {s['components_new']} ({s['added']} added, {s['removed']} removed, "
             f"{s['changed']} changed: {s['upgraded']} upgraded, {s['downgraded']} downgraded)"]
    if "introduced" in s:
        lines.append(f"Vulnerabilities: {s['vulnerabilities_old']} → {s['vulnerabilities_new']} "
                     f"({s['introduced']} introduced, {s['fixed']} fixed, {s['no_longer_reported']} no longer reported)")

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
    section("Vulnerabilities no longer reported", r.get("vulnerabilities_no_longer_reported") or [],
            lambda v: f"- {v['id']} in {v['name']} {v.get('version') or ''}")
    section("Added", r["added"], lambda c: f"- {c['name']} {', '.join(c['versions'])}".rstrip())
    section("Removed", r["removed"], lambda c: f"- {c['name']} {', '.join(c['versions'])}".rstrip())
    section("Changed version", [c for c in r["changed"] if c["direction"] != "downgraded"],
            lambda c: f"- {c['name']}: {', '.join(c['from']) or '(none)'} → {', '.join(c['to']) or '(none)'}")
    return "\n".join(lines) + "\n"
