"""Triage decisions carried from one scan to the next: a CycloneDX VEX document (firmbom's own
``sbom.cdx.json``/``vulns --cyclonedx`` output after review, or any CycloneDX 1.4+ ``vulnerabilities`` list)
whose entries hold an ``analysis`` is applied to the new findings of the same vulnerability and component.

Each rule targets explicit affected references and any versions provided for them.
A decision about one reference applies only to that part of a grouped finding.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

SUPPRESS = {"not_affected", "false_positive", "resolved", "resolved_with_pedigree"}
STATES = SUPPRESS | {"exploitable", "in_triage"}


def suppressed(f: Any) -> bool:
    an = f.get("analysis") if isinstance(f, dict) else getattr(f, "analysis", None)
    return bool(an) and an.get("state") in SUPPRESS


def load_vex(path: Path) -> list[dict[str, Any]]:
    """Read analyses and their explicit target references from a CycloneDX document."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    components: dict[str, dict] = {}

    def walk(cs):
        for c in cs or []:
            if c.get("bom-ref"):
                components[c["bom-ref"]] = c
            walk(c.get("components"))
    walk(doc.get("components"))
    rules = []
    for v in doc.get("vulnerabilities") or []:
        an = v.get("analysis") or {}
        if not v.get("id") or an.get("state") not in STATES:
            continue
        targets = {}
        for affected in v.get("affects") or []:
            ref = affected.get("ref")
            if not ref:
                continue
            component = components.get(ref, {})
            versions = affected.get("versions") or []
            applicable = {x["version"] for x in versions if x.get("version")
                          and (an["state"] not in SUPPRESS or x.get("status") != "affected")}
            if versions and not applicable:
                continue
            if component.get("version") and not versions:
                applicable.add(component["version"])
            targets[ref] = (component.get("purl"), applicable)
        analysis = {k: an[k] for k in ("state", "justification", "detail", "response") if an.get(k)}
        analysis["source"] = f"vex:{Path(path).name}"
        if targets:
            rules.append({"id": v["id"], "targets": targets, "analysis": analysis})
    return rules


def apply_vex(findings: list, rules: list[dict[str, Any]], subjects: dict | None = None) -> int:
    """Apply the first matching decision to each affected reference."""
    by_id: dict[str, list[dict]] = {}
    for rule in rules:
        by_id.setdefault(rule["id"], []).append(rule)
    result = []
    matched = 0
    subjects = subjects or {}
    for finding in findings:
        active = []
        for ref in finding.affects or [finding.component]:
            subject = subjects.get(ref)
            version = (subject.version if subject else None) or finding.version
            for rule in by_id.get(finding.id, ()):
                target = rule["targets"].get(ref)
                if target is None:
                    continue
                purl, versions = target
                if (purl and (not subject or purl != subject.purl)) or (versions and version not in versions):
                    continue
                result.append(replace(finding, component=ref, affects=[ref],
                                      name=subject.name if subject else finding.name, version=version,
                                      analysis=dict(rule["analysis"])))
                matched += 1
                break
            else:
                active.append(ref)
        if active:
            if finding.component in active:
                result.append(replace(finding, affects=active) if finding.affects else finding)
            else:
                ref = active[0]
                subject = subjects.get(ref)
                result.append(replace(finding, component=ref, affects=active,
                                      name=subject.name if subject else finding.name,
                                      version=(subject.version if subject else None) or finding.version))
    findings[:] = result
    return matched
