"""Triage decisions carried from one scan to the next: a CycloneDX VEX document (firmbom's own
``sbom.cdx.json``/``vulns --cyclonedx`` output after review, or any CycloneDX 1.4+ ``vulnerabilities`` list)
whose entries hold an ``analysis`` is applied to the new findings of the same vulnerability and component.

A rule matches a finding by vulnerability id and by the component it names: its name (resolved through the
document's components when the VEX is a full SBOM) or its bom-ref. A rule whose ``affects`` is empty applies to
every component. ``not_affected``, ``false_positive`` and ``resolved`` take the finding out of the affected
counts; ``in_triage`` and ``exploitable`` are recorded and keep it counted.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SUPPRESS = {"not_affected", "false_positive", "resolved", "resolved_with_pedigree"}
STATES = SUPPRESS | {"exploitable", "in_triage"}


def suppressed(f: Any) -> bool:
    an = f.get("analysis") if isinstance(f, dict) else getattr(f, "analysis", None)
    return bool(an) and an.get("state") in SUPPRESS


def load_vex(path: Path) -> list[dict[str, Any]]:
    """Rules {"id", "names", "refs", "analysis"} of a CycloneDX document."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    names: dict[str, str] = {}

    def walk(cs):
        for c in cs or []:
            if c.get("bom-ref") and c.get("name"):
                names[c["bom-ref"]] = c["name"].lower()
            walk(c.get("components"))
    walk(doc.get("components"))
    rules = []
    for v in doc.get("vulnerabilities") or []:
        an = v.get("analysis") or {}
        if not v.get("id") or an.get("state") not in STATES:
            continue
        refs = [a.get("ref") for a in v.get("affects") or [] if a.get("ref")]
        analysis = {k: an[k] for k in ("state", "justification", "detail", "response") if an.get(k)}
        analysis["source"] = f"vex:{Path(path).name}"
        rules.append({"id": v["id"], "refs": set(refs), "names": {names[r] for r in refs if r in names},
                      "analysis": analysis})
    return rules


def apply_vex(findings: list, rules: list[dict[str, Any]]) -> int:
    """Set the analysis of every finding a rule matches (a rule overrides firmbom's own analysis). Returns how
    many findings were matched."""
    by_id: dict[str, list[dict]] = {}
    for r in rules:
        by_id.setdefault(r["id"], []).append(r)
    n = 0
    for f in findings:
        for r in by_id.get(f.id, ()):
            targets = set(f.affects or [f.component])
            if not r["refs"] or targets & r["refs"] or (f.name or "").lower() in r["names"]:
                f.analysis = dict(r["analysis"])
                n += 1
                break
    return n
