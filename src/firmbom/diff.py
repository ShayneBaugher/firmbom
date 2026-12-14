"""What changed between two releases of a firmware: components added, removed and changed version, and the
vulnerabilities each change brings in or fixes. Inputs are firmbom scan.json files (with or without matched
vulnerabilities), CycloneDX JSON or SPDX 2 JSON documents."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .package_identity import package_identity
from .vulns.match import _DISTRO_PACKAGE_TYPES, _DISTRO_SOURCES, _purl_parts, _source_coordinate, subjects_from_components
from .vulns.versions import cmp_generic, compare_ecosystem
from .vulns.vex import suppressed


def _key(c: dict) -> str:
    """A component's identity across releases: its package type and name (purl without version), else its name."""
    identity = package_identity(c.get("purl"))
    key = identity[0] + "/" + "/".join(identity[1]) if identity else f"name/{(c.get('name') or '').lower()}"
    return f"{c['image']}/{key}" if c.get("image") else key


def _version_scheme(c: dict) -> str:
    """Order the displayed release in its own coordinate system."""
    p = _purl_parts(c.get("purl") or "")
    if p is None or p[0] == "generic":
        return "upstream"
    if p[0] in _DISTRO_PACKAGE_TYPES and p[3] and p[3] != c.get("version"):
        props = c.get("properties") or {}
        return "upstream" if props.get("firmbom:upstream_version") == c.get("version") else "unknown"
    return p[0]


def _compare(a: str, b: str, scheme: str) -> int | None:
    return cmp_generic(a, b) if scheme == "upstream" else compare_ecosystem(a, b, scheme)


def _tracker_versions(components: list[dict], project: str | None) -> set[str]:
    versions: set[str] = set()
    subjects, _ = subjects_from_components(components)
    for sub in subjects:
        p = _purl_parts(sub.purl or "")
        if p is None or p[0] not in ("deb", "apk", "rpm"):
            return set()
        name, version, conflict = _source_coordinate(sub, p)
        binary = p[3] or sub.version
        if conflict or (p[0] == "deb" and not version and re.search(r"\+b[0-9]+$", binary or "")):
            return set()
        if p[0] == "rpm" and project == p[2]:
            name, version = p[2], binary
        if project and project != (name or p[2]):
            return set()
        if not (version or binary):
            return set()
        versions.add(version or binary)
    return versions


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
                              "image": props.get("firmbom:image"), "properties": props})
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
            # a scan not stated complete is partial: its missing findings may be lost visibility, not fixes
            if (int(props.get("firmbom:scan:coverage.unextracted_containers", "0") or 0)
                    or props.get("firmbom:scan:scan_status") != "complete"):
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
    completeness = doc.get("completeness") or {}
    partial = bool(doc.get("unextracted") or doc.get("limits_hit") or doc.get("errors")
                   or completeness.get("complete") is False
                   or (doc.get("info") or {}).get("scan_status", "complete") != "complete"
                   or any(i.get("status") != "complete" for i in doc.get("images", [])))
    return comps, finds, ({"database": assessment.get("database", {}), "partial": partial}
                          if isinstance(assessment, dict) else None)


def diff(old_path: Path, new_path: Path) -> dict[str, Any]:
    old_c, old_f, old_assessment = load(old_path)
    new_c, new_f, new_assessment = load(new_path)

    def group(cs):
        out: dict[str, dict] = {}
        for c in cs:
            if c.get("type") in ("firmware", "cryptographic-asset"):
                continue
            g = out.setdefault(_key(c), {"name": c.get("name"), "versions": set(), "schemes": set(), "components": []})
            g["components"].append(c)
            if c.get("version"):
                g["versions"].add(str(c["version"]))
                g["schemes"].add(_version_scheme(c))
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
        if len(va) == 1 and len(vb) == 1 and a[k]["schemes"] == b[k]["schemes"] and len(a[k]["schemes"]) == 1:
            c = _compare(next(iter(vb)), next(iter(va)), next(iter(a[k]["schemes"]))) or 0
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
    sevkey = lambda f: (-(f.get("score") or 0), f["id"], f["key"])  # noqa: E731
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
    # the same, identified vulnerability database on both sides: two unknown identities are not "the same"
    comparable = comparable and bool(old_assessment.get("database")) \
        and old_assessment.get("database") == new_assessment.get("database")

    def confirmed(f):
        if not comparable:
            return False
        key = f["key"]
        if key not in b:  # the component left the image: removal, not a verified fix (listed apart)
            return False
        if key not in a or not f["fixed_in"]:
            return False
        prior = va_[(f["id"], key)]
        source = prior.get("source", "")
        if prior.get("fix_basis") == "range_end":
            return False
        if source in ("nvd", "cve5") and "published" not in (prior.get("fix_basis"), prior.get("fixed_evidence")):
            return False  # older reports called inferred range ends fixes
        if source.split(":")[0] in _DISTRO_SOURCES:
            previous = _tracker_versions(a[key]["components"], prior.get("project"))
            current = _tracker_versions(b[key]["components"], prior.get("project"))
            if len(previous) != 1 or len(current) != 1:
                return False
            old_version, new_version = next(iter(previous)), next(iter(current))
            return (compare_ecosystem(new_version, old_version, source) == 1
                    and compare_ecosystem(new_version, f["fixed_in"], source) in (0, 1))
        if source and source not in ("nvd", "cve5") and a[key]["schemes"] == {"upstream"}:
            return False
        if a[key]["schemes"] != b[key]["schemes"] or len(a[key]["schemes"]) != 1:
            return False
        versions = b[key]["versions"]
        scheme = next(iter(b[key]["schemes"]))
        return (len(versions) == 1 and versions.isdisjoint(a[key]["versions"])
                and _compare(next(iter(versions)), f["fixed_in"], scheme) in (0, 1))

    fixed = [f for f in no_longer_reported if confirmed(f)]
    # the component is gone from a comparable scan: the vulnerability left with it (removal, not remediation)
    removed_with = [f for f in no_longer_reported if f not in fixed and comparable and f["key"] not in b]
    disappeared = [f for f in no_longer_reported if f not in fixed and f not in removed_with]
    if with_vulns:
        summary.update({"vulnerabilities_old": len({i for i, _k in va_}), "vulnerabilities_new": len({i for i, _k in vb_}),
                        "introduced": len(introduced), "fixed": len(fixed),
                        "removed_with_component": len(removed_with), "no_longer_reported": len(disappeared),
                        "comparable": bool(comparable)})
    return {"summary": summary, "added": added, "removed": removed, "changed": changed,
            "vulnerability_assessments": {"old": old_assessment, "new": new_assessment},
            **({"vulnerabilities_introduced": introduced, "vulnerabilities_fixed": fixed,
                "vulnerabilities_removed_with_component": removed_with,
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
    section("Vulnerabilities removed with their component", r.get("vulnerabilities_removed_with_component") or [],
            lambda v: f"- {v['id']} in {v['name']} {v.get('version') or ''}")
    section("Vulnerabilities no longer reported", r.get("vulnerabilities_no_longer_reported") or [],
            lambda v: f"- {v['id']} in {v['name']} {v.get('version') or ''}")
    section("Added", r["added"], lambda c: f"- {c['name']} {', '.join(c['versions'])}".rstrip())
    section("Removed", r["removed"], lambda c: f"- {c['name']} {', '.join(c['versions'])}".rstrip())
    section("Changed version", [c for c in r["changed"] if c["direction"] != "downgraded"],
            lambda c: f"- {c['name']}: {', '.join(c['from']) or '(none)'} → {', '.join(c['to']) or '(none)'}")
    return "\n".join(lines) + "\n"
