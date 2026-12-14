"""Change report between two vulnerability findings runs (``firmbom vulns --since``).

The earlier run is a findings file (``firmbom vulns -o``) or the ``vulnerabilities`` section of a firmbom scan.json.
Findings are keyed by (vulnerability id, component name, component version). A finding present only now is ``new``,
only before is ``resolved``, and on both sides with a different severity, CVSS score, KEV flag, EPSS score, VEX
status or fixed release is ``changed`` (with old and new values per field). The rest are counted as ``unchanged``.
Output depends only on the two inputs: no timestamps, sorted lists, sorted keys.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..vex import SUPPRESS

FORMAT = "firmbom-vulns-changes/1"
# the fields whose change makes a finding "changed"; purl is compared only when both runs recorded one
COMPARED = ("severity", "score", "kev", "epss", "status", "fixed", "purl", "copies", "active_copies")


def load_previous(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """The findings and database identity of an earlier run. Raises ValueError with the reason when the file is not
    one (not JSON, not an object, no findings list, a finding without an id or name)."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path}: not a findings JSON file ({exc})") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not a findings JSON file (line {exc.lineno}: {exc.msg})") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: expected a findings JSON object (firmbom vulns -o FILE, or a scan.json)")
    body = doc
    if not isinstance(doc.get("findings"), list) and isinstance(doc.get("vulnerabilities"), dict):
        body = doc["vulnerabilities"]  # a firmbom scan.json
    findings = body.get("findings") if isinstance(body, dict) else None
    if not isinstance(findings, list):
        raise ValueError(f"{path}: no findings list (write one with firmbom vulns -o FILE, or use a scan.json)")
    for i, f in enumerate(findings):
        if not isinstance(f, dict) or not isinstance(f.get("id"), str) or not isinstance(f.get("name"), str) \
                or not (f.get("version") is None or isinstance(f.get("version"), str)):
            raise ValueError(f"{path}: finding {i} has no id, name or version as text")
    db = body.get("database")
    return findings, db if isinstance(db, dict) else None


def _entry(f: dict[str, Any], purl: str | None) -> dict[str, Any]:
    an = f.get("analysis") if isinstance(f.get("analysis"), dict) else {}
    return {
        "id": f["id"],
        "name": f["name"],
        "version": f.get("version") or "",
        "component": f.get("component"),
        "severity": f.get("severity"),
        "score": f.get("score"),
        "kev": bool(f.get("kev")),
        "epss": f.get("epss"),
        "status": an.get("state") or None,
        "fixed": f.get("fixed") or None,
        "purl": purl or f.get("purl") or None,
    }


def _index(findings: list[dict[str, Any]], purl_of: dict[str, str] | None) -> dict[tuple, dict[str, Any]]:
    """One entry per key, over every copy a finding groups (its ``affects``). Copies of one key are counted, not
    collapsed: ``copies`` and ``active_copies`` (those no VEX decision suppresses) are compared like any other
    field, so a new unsuppressed copy of a known finding is a change to act on. The shown fields come from the
    highest-ranked active copy (then any copy), so the result does not depend on list order."""
    groups: dict[tuple, list[dict[str, Any]]] = {}
    for f in findings:
        for ref in f.get("affects") or [f.get("component")]:
            e = _entry({**f, "component": ref}, (purl_of or {}).get(ref))
            groups.setdefault((e["id"], e["name"], e["version"]), []).append(e)
    out: dict[tuple, dict[str, Any]] = {}
    for key, es in groups.items():
        active = [e for e in es if e["status"] not in SUPPRESS]
        best = max(active or es, key=_rank)
        out[key] = {**best, "copies": len(es), "active_copies": len(active)}
    return out


def _rank(e: dict[str, Any]) -> tuple:
    return (e["score"] or 0, json.dumps(e, sort_keys=True, default=str))


def _ident(e: dict[str, Any]) -> dict[str, Any]:
    return {"id": e["id"], "name": e["name"], "version": e["version"], "component": e["component"],
            "suppressed": not e.get("active_copies", 0 if e["status"] in SUPPRESS else 1)}


def _order(e: dict[str, Any]) -> tuple:
    return (e["id"], e["name"], e["version"], e["component"] or "")


def diff_findings(previous: list[dict[str, Any]], current: list[dict[str, Any]], purl_of: dict[str, str] | None = None,
                  prev_db: dict[str, Any] | None = None, cur_db: dict[str, Any] | None = None) -> dict[str, Any]:
    """The change report. ``purl_of`` maps a current component reference to its purl (findings do not carry it)."""
    before = _index(previous, None)
    now = _index(current, purl_of)
    new, resolved, changed, unchanged = [], [], [], 0
    for key in sorted(set(before) | set(now)):
        a, b = before.get(key), now.get(key)
        if a is None:
            new.append({**_ident(b), **{k: b[k] for k in ("severity", "score", "kev", "epss", "status", "fixed")}})
        elif b is None:
            resolved.append(_ident(a))
        else:
            fields = {}
            for k in COMPARED:
                if k == "purl" and (not a["purl"] or not b["purl"]):
                    continue
                if k in ("copies", "active_copies") and a["copies"] == b["copies"] == 1:
                    continue  # one copy on each side: its status already says whether it is active

                if a[k] != b[k]:
                    fields[k] = {"old": a[k], "new": b[k]}
            if fields:
                changed.append({**_ident(b), "changes": fields})
            else:
                unchanged += 1
    new.sort(key=_order)
    resolved.sort(key=_order)
    changed.sort(key=_order)
    # to act on: a new finding with an active copy, or a changed one that is active (including one whose active
    # copies grew while its other fields stayed the same)
    actionable = sum(1 for x in new if not x["suppressed"]) + sum(1 for x in changed if not x["suppressed"])
    return {
        "format": FORMAT,
        "database": {"previous": prev_db, "current": cur_db},
        "summary": {"new": len(new), "resolved": len(resolved), "changed": len(changed), "unchanged": unchanged,
                    "actionable": actionable},
        "new": new,
        "changed": changed,
        "resolved": resolved,
    }


def write_changes(path: Path, report: dict[str, Any]) -> None:
    path.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def change_lines(report: dict[str, Any], limit: int) -> list[str]:
    """The printed summary: one line for the counts, then the new and changed findings (up to ``limit``)."""
    s = report["summary"]
    out = [f"changes: {s['new']} new, {s['changed']} changed, {s['resolved']} resolved, {s['unchanged']} unchanged"
           + (f"; {s['actionable']} to act on" if s["actionable"] else "")]
    for x in report["new"][:limit]:
        out.append(f"  + {x['id']:18} {x['name']} {x['version']}  {x['severity'] or '?'}"
                   + (f" {x['score']}" if x["score"] else "") + ("  [KEV]" if x["kev"] else "")
                   + ("  (VEX: not affected)" if x["suppressed"] else ""))
    for x in report["changed"][:limit]:
        parts = ", ".join(f"{k} {v['old']} -> {v['new']}" for k, v in x["changes"].items())
        out.append(f"  ~ {x['id']:18} {x['name']} {x['version']}: {parts}")
    return out
