"""CSAF 2.0 VEX profile documents (csaf_vex): writer and reader over the neutral entries of vex_io.

- product_tree: product_name -> product_version -> product (a product with no version sits directly under its
  product_name); product_identification_helper carries the purl, CPE and hashes;
- vulnerabilities: product_status groups, flags for the not-affected justifications, threats of category impact for
  the not-affected impact texts, remediations, scores (CVSS v3.x and v4.0 for CVE ids) and the description note;
- tracking: a stable id, the version, and a revision history with one entry per revision.
"""

from __future__ import annotations

import re
from typing import Any

from .. import __version__
from ..vex_io import effective_action, entry_key, finalize, is_cve, norm_hashes, purl_version, range_end_text

NAMESPACE = "https://firmbom.invalid/"
_STATUS_GROUP = {"affected": "known_affected", "not_affected": "known_not_affected", "fixed": "fixed",
                 "under_investigation": "under_investigation"}
_GROUP_STATUS = {v: k for k, v in _STATUS_GROUP.items()}
_FIXED = re.compile(r"^Fixed in version (.+)\.$")
_RANGE_END = re.compile(r"^First version outside the affected range is (.+)\.$")


def _severity(score: float) -> str:
    if score == 0:
        return "NONE"
    if score < 4:
        return "LOW"
    if score < 7:
        return "MEDIUM"
    if score < 9:
        return "HIGH"
    return "CRITICAL"


def _helper(p: dict[str, Any]) -> dict[str, Any]:
    h: dict[str, Any] = {}
    if p.get("purl"):
        h["purl"] = p["purl"]
    if p.get("cpe"):
        h["cpe"] = p["cpe"]
    if p.get("hashes"):
        h["hashes"] = [{"filename": p.get("name") or p["id"],
                        "file_hashes": [{"algorithm": k, "value": v} for k, v in sorted(p["hashes"].items())]}]
    return h


def _product(p: dict[str, Any]) -> dict[str, Any]:
    prod: dict[str, Any] = {"name": p.get("name") or p["id"], "product_id": p["id"]}
    if p.get("version"):
        prod["name"] = f"{prod['name']} {p['version']}"
    helper = _helper(p)
    if helper:
        prod["product_identification_helper"] = helper
    return prod


def _product_tree(products: dict[str, dict[str, Any]]) -> dict[str, Any]:
    by_name: dict[str, list[dict[str, Any]]] = {}
    unnamed: list[dict[str, Any]] = []
    for pid in sorted(products):
        p = products[pid]
        name = p.get("name") or p["id"]
        if p.get("version"):
            by_name.setdefault(name, []).append({"category": "product_version", "name": p["version"],
                                                  "product": _product(p)})
        else:
            unnamed.append({"category": "product_name", "name": name, "product": _product(p)})
    branches = []
    for name in sorted(by_name):
        branches.append({"category": "product_name", "name": name, "branches": by_name[name]})
    branches.extend(sorted(unnamed, key=lambda n: (n["name"], n["product"]["product_id"])))
    # each product is defined once (mandatory test 6.1.2): in the branches, not also in full_product_names
    return {"branches": branches}


def _remediation_items(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Name known fix versions and give an action for affected products without an identified target."""
    groups: dict[tuple[str, str], list[str]] = {}
    for e in entries:
        if e["status"] != "affected":
            continue
        pid = e["product"]["id"]
        fixed = e.get("fixed")
        if fixed:
            details = range_end_text(fixed) + "." if e.get("fix_basis") == "range_end" else f"Fixed in version {fixed}."
            groups.setdefault(("vendor_fix", details), []).append(pid)
        if e.get("action") or not fixed:
            category = "mitigation" if fixed or e.get("has_upper_bound") else "none_available"
            groups.setdefault((category, effective_action(e)), []).append(pid)
    return [{"category": cat, "details": text, "product_ids": sorted(set(ids))}
            for (cat, text), ids in sorted(groups.items())]


def to_csaf(entries: list[dict[str, Any]], meta: dict[str, Any]) -> dict[str, Any]:
    entries = sorted(entries, key=entry_key)
    products: dict[str, dict[str, Any]] = {}
    for e in entries:
        products.setdefault(e["product"]["id"], e["product"])
    by_vuln: dict[str, list[dict[str, Any]]] = {}
    for e in entries:
        by_vuln.setdefault(e["vulnerability"], []).append(e)

    vulns = []
    for vid, es in by_vuln.items():
        v: dict[str, Any] = {}
        ids = []
        if is_cve(vid):
            v["cve"] = vid
        else:
            ids.append({"system_name": "firmbom:id", "text": vid})
        aliases = sorted({a for e in es for a in e.get("aliases") or []} - {vid})
        ids.extend({"system_name": "firmbom:alias", "text": a} for a in aliases)
        if ids:
            v["ids"] = ids
        descs = sorted({e["description"] for e in es if e.get("description")})
        if descs:
            v["notes"] = [{"category": "description", "text": descs[0]}]
        status: dict[str, list[str]] = {}
        for e in es:
            status.setdefault(_STATUS_GROUP[e["status"]], []).append(e["product"]["id"])
        v["product_status"] = {g: sorted(set(ids)) for g, ids in sorted(status.items())}
        flags: dict[str, list[str]] = {}
        threats: dict[str, list[str]] = {}
        for e in es:
            if e["status"] == "not_affected" and e.get("justification"):
                flags.setdefault(e["justification"], []).append(e["product"]["id"])
            # the impact text: the reason a product is not affected, or why its status is not yet determined
            if e["status"] in ("not_affected", "under_investigation") and e.get("impact"):
                threats.setdefault(e["impact"], []).append(e["product"]["id"])
        if flags:
            v["flags"] = [{"label": k, "product_ids": sorted(set(x))} for k, x in sorted(flags.items())]
        if threats:
            v["threats"] = [{"category": "impact", "details": k, "product_ids": sorted(set(x))}
                            for k, x in sorted(threats.items())]
        remediations = _remediation_items(es)
        if remediations:
            v["remediations"] = remediations
        scores: dict[str, list[str]] = {}
        cvss_of: dict[str, dict[str, Any]] = {}
        if is_cve(vid):
            for e in es:
                if e.get("cvss"):
                    key = f"{e['cvss']['version']}|{e['cvss']['vector']}|{e['cvss']['score']}"
                    cvss_of[key] = e["cvss"]
                    scores.setdefault(key, []).append(e["product"]["id"])
        if scores:
            items = []
            for key in sorted(scores):
                c = cvss_of[key]
                block = {"version": c["version"], "vectorString": c["vector"], "baseScore": c["score"],
                         "baseSeverity": _severity(c["score"])}
                name = "cvss_v4" if c["version"] == "4.0" else "cvss_v3"
                items.append({"cve": vid, "products": sorted(set(scores[key])), name: block})
            v["scores"] = items
        vulns.append(v)

    revisions = meta.get("revisions") or [{"number": meta.get("version") or 1, "date": meta.get("timestamp"),
                                           "summary": "Initial release."}]
    tracking = {"id": meta.get("tracking_id") or "FIRMBOM-VEX", "status": "draft",
                "version": str(meta.get("version") or 1),
                "initial_release_date": revisions[0]["date"], "current_release_date": revisions[-1]["date"],
                "revision_history": [{"date": r["date"], "number": str(r["number"]), "summary": r["summary"]}
                                     for r in revisions],
                "generator": {"engine": {"name": "firmbom", "version": __version__}}}
    return {
        "document": {"category": "csaf_vex", "csaf_version": "2.0",
                     "publisher": {"category": "other", "name": "firmbom", "namespace": NAMESPACE},
                     "title": "Vulnerability status statements from firmbom",
                     "tracking": tracking},
        "product_tree": _product_tree(products),
        "vulnerabilities": vulns,
    }


def _walk_tree(nodes: list[dict[str, Any]], name: str | None, out: dict[str, dict[str, Any]]) -> None:
    for node in nodes or []:
        cat = node.get("category")
        if cat == "product_name":
            if node.get("product"):
                _add_product(node["product"], node["name"], None, out)
            _walk_tree(node.get("branches") or [], node["name"], out)
        elif cat == "product_version" and node.get("product"):
            _add_product(node["product"], name, node["name"], out)


def _add_product(prod: dict[str, Any], name: str | None, version: str | None, out: dict[str, dict[str, Any]]) -> None:
    helper = prod.get("product_identification_helper") or {}
    purl = helper.get("purl") or None
    hashes = {}
    for h in helper.get("hashes") or []:
        for fh in h.get("file_hashes") or []:
            hashes.update(norm_hashes({fh.get("algorithm"): fh.get("value")}))
    out[prod["product_id"]] = {"id": prod["product_id"], "purl": purl, "name": name,
                               "version": version or purl_version(purl), "cpe": helper.get("cpe"),
                               "hashes": dict(sorted(hashes.items()))}


def from_csaf(doc: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    d = doc.get("document") or {}
    if d.get("category") != "csaf_vex":
        raise ValueError("not a CSAF VEX document")
    tr = d.get("tracking") or {}
    revisions = [{"number": int(r["number"]), "date": r["date"], "summary": r.get("summary", "")}
                 for r in tr.get("revision_history") or []]
    products: dict[str, dict[str, Any]] = {}
    _walk_tree((doc.get("product_tree") or {}).get("branches") or [], None, products)
    entries = []
    for v in doc.get("vulnerabilities") or []:
        ids = v.get("ids") or []
        vid = v.get("cve") or next((i["text"] for i in ids if i.get("system_name") == "firmbom:id"), None)
        if not vid:
            raise ValueError("CSAF vulnerability without an id")
        aliases = sorted({i["text"] for i in ids if i.get("system_name") == "firmbom:alias"} - {vid})
        desc = next((n["text"] for n in v.get("notes") or [] if n.get("category") == "description"), None)
        status_of: dict[str, str] = {}
        for group, st in (v.get("product_status") or {}).items():
            if group not in _GROUP_STATUS:
                continue
            for pid in st or []:
                status_of[pid] = _GROUP_STATUS[group]
        justification: dict[str, str] = {}
        for f in v.get("flags") or []:
            for pid in f.get("product_ids") or []:
                justification[pid] = f["label"]
        impact: dict[str, str] = {}
        for t in v.get("threats") or []:
            if t.get("category") == "impact":
                for pid in t.get("product_ids") or []:
                    impact[pid] = t["details"]
        fixed: dict[str, str] = {}
        inferred: set[str] = set()
        mitigated: set[str] = set()
        action: dict[str, str] = {}
        for r in v.get("remediations") or []:
            for pid in r.get("product_ids") or []:
                if r.get("category") == "vendor_fix":
                    details = r.get("details") or ""
                    m = _RANGE_END.match(details)
                    if m:
                        inferred.add(pid)
                    else:
                        m = _FIXED.match(details)
                    if m:
                        fixed[pid] = m.group(1)
                elif r.get("category") in ("none_available", "mitigation") and r.get("details"):
                    action[pid] = r["details"]
                    if r["category"] == "mitigation":
                        mitigated.add(pid)
        cvss: dict[str, dict[str, Any]] = {}
        for s in v.get("scores") or []:
            for key, ver in (("cvss_v3", None), ("cvss_v4", "4.0")):
                if s.get(key):
                    block = s[key]
                    for pid in s.get("products") or []:
                        cvss[pid] = {"version": ver or block["version"], "vector": block["vectorString"],
                                     "score": float(block["baseScore"])}
        for pid, st in sorted(status_of.items()):
            if pid not in products:
                raise ValueError(f"CSAF product {pid} is not in the product tree")
            entries.append(finalize({
                "vulnerability": vid, "aliases": aliases, "description": desc,
                "cvss": cvss.get(pid) if is_cve(vid) else None, "product": products[pid],
                "status": st, "justification": justification.get(pid), "impact": impact.get(pid),
                "action": action.get(pid), "fixed": fixed.get(pid), "timestamp": None, "last_updated": None,
                "fix_basis": "range_end" if pid in inferred else None, "has_upper_bound": pid in mitigated,
            }))
    meta = {"seed": None, "tracking_id": tr.get("id"), "version": int(tr.get("version") or 1),
            "timestamp": revisions[0]["date"] if revisions else None,
            "last_updated": revisions[-1]["date"] if revisions else None, "revisions": revisions}
    return sorted(entries, key=entry_key), meta
