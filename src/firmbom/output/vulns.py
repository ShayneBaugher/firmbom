"""Vulnerability findings as CycloneDX 1.6 ``vulnerabilities``."""

from __future__ import annotations

from typing import Any


def _method(vector: str | None) -> str | None:
    if not vector:
        return None
    if vector.startswith("CVSS:4.0"):
        return "CVSSv4"
    if vector.startswith("CVSS:3.1"):
        return "CVSSv31"
    if vector.startswith("CVSS:3.0"):
        return "CVSSv3"
    if vector.startswith("AV:"):
        return "CVSSv2"
    return "other"


def _source(fid: str) -> dict[str, str]:
    if fid.startswith("CVE-"):
        return {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{fid}"}
    return {"name": "OSV", "url": f"https://osv.dev/vulnerability/{fid}"}


def cdx_vulnerabilities(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One entry per vulnerability id; every component a finding names is listed in ``affects``."""
    by_id: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for f in findings:
        v = by_id.get(f["id"])
        if v is None:
            v = {"bom-ref": f"vuln:{f['id']}", "id": f["id"], "source": _source(f["id"])}
            if f.get("advisories"):
                v["references"] = [{"id": a, "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{a}"}}
                                   for a in sorted(set(f["advisories"])) if a != f["id"]]
            rating: dict[str, Any] = {"source": {"name": "NVD" if f.get("score") is not None else f.get("source", "")}}
            if f.get("score") is not None:
                rating["score"] = f["score"]
            if f.get("severity"):
                rating["severity"] = f["severity"]
            m = _method(f.get("vector"))
            if m:
                rating["method"] = m
                rating["vector"] = f["vector"]
            if len(rating) > 1:
                v["ratings"] = [rating]
            cwes = [int(c[4:]) for c in f.get("cwes") or [] if c[4:].isdigit()]
            if cwes:
                v["cwes"] = cwes
            if f.get("description"):
                v["description"] = f["description"]
            if f.get("published"):
                v["published"] = f["published"] if "Z" in f["published"] or "+" in f["published"] \
                    else f["published"] + "Z"
            props = []
            if f.get("kev"):
                props.append({"name": "firmbom:vuln:known_exploited", "value": "true"})
            if f.get("epss") is not None:
                props.append({"name": "firmbom:vuln:epss", "value": str(f["epss"])})
            if props:
                v["properties"] = props
            v["affects"] = []
            by_id[f["id"]] = v
            order.append(f["id"])
        an = f.get("analysis")
        off = bool(an) and an.get("state") in ("not_affected", "false_positive", "resolved", "resolved_with_pedigree")
        status = "unaffected" if off else "affected"
        seen = {a["ref"] for a in v["affects"]}
        for ref in f.get("affects") or [f["component"]]:
            if ref not in seen:
                seen.add(ref)
                v["affects"].append({"ref": ref, "versions": [{"version": f["version"], "status": status}]})
        # the analysis holds only while no finding of this vulnerability is affected
        if an and (not v.get("_affected") or not off):
            v["analysis"] = {k: an[k] for k in ("state", "justification", "response", "detail") if an.get(k)}
            if not off:
                v["_affected"] = True
        elif not an:
            v["_affected"] = True
            v.pop("analysis", None)
        basis = f.get("basis")
        if basis:
            v.setdefault("properties", [])
            entry = {"name": "firmbom:vuln:match", "value": f"{f['component']}: {basis}"}
            if entry not in v["properties"]:
                v["properties"].append(entry)
        if f.get("fixed"):
            rec = f"{f['name']}: fixed in {f['fixed']}"
            v["recommendation"] = rec if not v.get("recommendation") else (
                v["recommendation"] if rec in v["recommendation"] else v["recommendation"] + "; " + rec)
    for v in by_id.values():
        v.pop("_affected", None)
    return [by_id[i] for i in order]


CSV_COLUMNS = ("id", "state", "severity", "score", "epss", "kev", "name", "version", "fixed", "component", "affects",
               "cwes", "advisories", "justification", "detail", "basis", "description")


def _cell(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        v = " ".join(str(x) for x in v)
    s = str(v)
    # a cell a spreadsheet would run as a formula (descriptions are third-party text)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def findings_csv(findings: list[dict[str, Any]]) -> str:
    """One row per finding; ``state`` is the VEX analysis state, "affected" when there is none."""
    import csv
    import io
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for f in findings:
        an = f.get("analysis") or {}
        row = {**f, "state": an.get("state") or "affected", "justification": an.get("justification"),
               "detail": an.get("detail"), "kev": "yes" if f.get("kev") else ""}
        w.writerow([_cell(row.get(k)) for k in CSV_COLUMNS])
    return out.getvalue()