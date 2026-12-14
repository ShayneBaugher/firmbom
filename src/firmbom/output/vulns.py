"""Vulnerability findings as CycloneDX 1.6 ``vulnerabilities``."""

from __future__ import annotations

import json
from typing import Any

from ..vex_io import range_end_text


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


def _add_prop(v: dict[str, Any], name: str, value: str) -> None:
    entry = {"name": name, "value": value}
    props = v.setdefault("properties", [])
    if entry not in props:
        props.append(entry)


def _min_prop(v: dict[str, Any], name: str, value: int) -> None:
    """A property holding the lowest of several numbers (the priority across a vulnerability's components)."""
    props = v.setdefault("properties", [])
    for p in props:
        if p["name"] == name:
            p["value"] = str(min(int(p["value"]), value))
            return
    props.append({"name": name, "value": str(value)})


def _eol_text(eol: dict[str, Any]) -> str:
    cycle = f"{eol.get('product')} {eol.get('cycle')}"
    if "eol" not in eol:
        return f"{cycle} (release cycle)"
    if not eol["eol"]:
        return f"{cycle} supported"
    return f"{cycle} end of life" + (f" from {eol['eol_from']}" if eol.get("eol_from") else "")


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
            rating: dict[str, Any] = {"source": {"name": f.get("rating_source") or f.get("source", "")}}
            if f.get("score") is not None:
                rating["score"] = f["score"]
            if f.get("severity"):
                rating["severity"] = f["severity"]
            m = _method(f.get("vector"))
            if m:
                rating["method"] = m
                rating["vector"] = f["vector"]
            ratings = [rating] if len(rating) > 1 else []
            if f.get("epss") is not None:
                # EPSS is a probability, not a CVSS-style severity: a rating with method "other" that says so
                ratings.append({"source": {"name": "FIRST EPSS", "url": "https://www.first.org/epss"},
                                "score": f["epss"], "method": "other",
                                "justification": "EPSS probability of exploitation within 30 days"
                                + (f"; percentile {f['epss_percentile']}" if f.get("epss_percentile") is not None
                                   else "")})
            if ratings:
                v["ratings"] = ratings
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
                if f.get("kev_due"):
                    props.append({"name": "firmbom:vuln:kev_due_date", "value": f["kev_due"]})
                if f.get("kev_ransomware"):
                    props.append({"name": "firmbom:vuln:kev_ransomware_use", "value": f["kev_ransomware"]})
            if f.get("epss") is not None:
                props.append({"name": "firmbom:vuln:epss", "value": str(f["epss"])})
            for x in f.get("exploits") or []:
                props.append({"name": "firmbom:vuln:exploit", "value": x})
            if props:
                v["properties"] = props
            v["affects"] = []
            v["_rows"] = []
            by_id[f["id"]] = v
            order.append(f["id"])
        an = f.get("analysis")
        off = bool(an) and an.get("state") in ("not_affected", "false_positive", "resolved", "resolved_with_pedigree")
        # no version established and no decision: the status is unknown, not affected (see vex_io.unversioned_reason)
        unknown = not an and not f.get("version")
        status = "unaffected" if off else ("unknown" if unknown else "affected")
        by_ref = {a["ref"]: a for a in v["affects"]}
        affected_versions = f.get("affected_versions") or {}
        for ref in f.get("affects") or [f["component"]]:
            if f.get("version"):
                ver = {"version": affected_versions.get(ref, f["version"]), "status": status}
            else:  # unversioned: every release the fingerprint allows, as a CycloneDX version range
                ver = {"range": "vers:generic/" + "|".join(f.get("candidate_versions") or []), "status": status}
            if ref not in by_ref:
                by_ref[ref] = {"ref": ref, "versions": []}
                v["affects"].append(by_ref[ref])
            if ver not in by_ref[ref]["versions"]:  # every distinct version row of a repeated reference
                by_ref[ref]["versions"].append(ver)
        # collected now, decided once below: the order of the findings cannot change the aggregate
        if an:
            v["_rows"].append(("off" if off else "open", {k: an[k] for k in ("state", "justification", "response",
                                                                          "detail") if an.get(k)}))
        elif f.get("version"):
            v["_rows"].append(("affected", None))
        else:
            from ..vex_io import unversioned_reason
            v["_rows"].append(("unknown", unversioned_reason(f)))
        basis = f.get("basis")
        if basis:
            _add_prop(v, "firmbom:vuln:match", f"{f['component']}: {basis}")
        for st in f.get("applicability") or []:  # the fix-presence decision and the evidence it rests on
            if st.get("check") == "patch-presence":
                ev = "; ".join(f"{k}={val}" for k, val in (st.get("evidence") or []))
                _add_prop(v, "firmbom:patch-presence",
                          f"{st['result']}: {st['detail']}" + (f" [{ev}]" if ev else ""))
        if f.get("eol"):
            _add_prop(v, "firmbom:vuln:component_release", f"{f['component']}: {_eol_text(f['eol'])}")
        for d in f.get("range_disagreements") or []:
            verdict = "affects" if d.get("affected") else "does not affect"
            _add_prop(v, "firmbom:vuln:range_disagreement",
                      f"{f['component']}: {d['source']} {verdict} this version, range {d['range']}"
                      + (f", fixed {d['fixed']}" if d.get("fixed") else "")
                      + (f", range ends before {d['range_end']}" if d.get("range_end") else ""))
        if f.get("priority") is not None:
            _min_prop(v, "firmbom:vuln:priority", f["priority"])
        if f.get("range_end"):
            _add_prop(v, "firmbom:vuln:range_end", f"{f['component']}: {f['range_end']}")
        fixed = f.get("fixed") or f.get("range_end")
        if fixed:
            if f.get("fix_basis") == "range_end" or f.get("range_end") == fixed:
                sentence = range_end_text(fixed)
                fix_text = sentence[0].lower() + sentence[1:]
            else:
                fix_text = f"fixed in {fixed}"
            rec = f"{f['name']}: {fix_text}"
            v["recommendation"] = rec if not v.get("recommendation") else (
                v["recommendation"] if rec in v["recommendation"] else v["recommendation"] + "; " + rec)
    for v in by_id.values():
        rows = v.pop("_rows")
        kinds = {k for k, _ in rows}
        open_ = sorted((a for k, a in rows if k == "open"), key=lambda a: json.dumps(a, sort_keys=True))
        off = sorted((a for k, a in rows if k == "off"), key=lambda a: json.dumps(a, sort_keys=True))
        if "affected" in kinds:  # one affected copy: no aggregate decision suppresses the vulnerability
            if open_:
                v["analysis"] = open_[0]
        elif open_:
            v["analysis"] = open_[0]
        elif "unknown" in kinds:  # no version anywhere and no open decision: under investigation, with the reasons
            v["analysis"] = {"state": "in_triage",
                             "detail": "; ".join(sorted({a for k, a in rows if k == "unknown"}))}
        elif off:  # every finding of the vulnerability was decided not affected or fixed
            v["analysis"] = off[0]
    return [by_id[i] for i in order]


CSV_COLUMNS = ("id", "state", "severity", "score", "epss", "kev", "name", "version", "fixed", "component", "affects",
               "cwes", "advisories", "justification", "detail", "basis", "description",
               # prioritisation (appended: the earlier columns keep their places)
               "priority", "epss_percentile", "kev_due", "kev_ransomware", "exploits", "eol", "fixed_in",
               "range_disagreements")


def _cell(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        v = " ".join(str(x) for x in v)
    s = str(v)
    # a cell a spreadsheet would run as a formula (descriptions are third-party text)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def findings_csv(findings: list[dict[str, Any]]) -> str:
    """One row per finding; ``state`` is the VEX analysis state: "affected" for a version match with no decision,
    "in_triage" when no version was established (the same rule as the CycloneDX output)."""
    import csv
    import io
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for f in findings:
        an = f.get("analysis") or {}
        eol = f.get("eol") or {}
        state = an.get("state") or ("affected" if f.get("version") else "in_triage")
        fixed = f.get("fixed") or f.get("range_end")
        row = {**f, "state": state, "justification": an.get("justification"), "fixed": fixed,
               "detail": an.get("detail"), "kev": "yes" if f.get("kev") else "",
               "eol": _eol_text(eol) if eol else None, "fixed_in": fixed,
               "range_disagreements": [f"{d['source']}: {d['range']}" for d in f.get("range_disagreements") or []]}
        w.writerow([_cell(row.get(k)) for k in CSV_COLUMNS])
    return out.getvalue()
