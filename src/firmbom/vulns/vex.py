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

from ..core.identifiers import bare_purl

SUPPRESS = {"not_affected", "false_positive", "resolved", "resolved_with_pedigree"}
STATES = SUPPRESS | {"exploitable", "in_triage"}


def suppressed(f: Any) -> bool:
    an = f.get("analysis") if isinstance(f, dict) else getattr(f, "analysis", None)
    return bool(an) and an.get("state") in SUPPRESS


def load_vex(path: Path) -> list[dict[str, Any]]:
    """Read analyses and their explicit target references from a CycloneDX document."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(doc, dict) and isinstance(doc.get("package"), list) and "bomFormat" not in doc:
        return _yocto_rules(doc, Path(path).name)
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
            rules.append({"id": v["id"], "targets": targets, "analysis": analysis, "source": analysis["source"]})
    return rules


def _yocto_rules(doc: dict[str, Any], fname: str) -> list[dict[str, Any]]:
    """Rules from a Yocto ``cve-summary.json`` / ``<image>.json`` (cve-check class): the build knows which CVEs
    its recipes patch (backports) or ignore (CVE_STATUS), which an upstream version range cannot show.
    Patched -> resolved, Ignored -> not_affected; Unpatched says nothing. A rule applies to the component of
    that recipe name only."""
    rules = []
    for pkg in doc.get("package") or []:
        name = str(pkg.get("name") or "").lower()
        if not name:
            continue
        for iss in pkg.get("issue") or []:
            cid, status = iss.get("id"), str(iss.get("status") or "")
            if not cid or status not in ("Patched", "Ignored"):
                continue
            detail = str(iss.get("detail") or ("backported patch" if status == "Patched" else "ignored"))
            rules.append({"id": cid, "refs": set(), "names": {name}, "names_only": True,
                          "analysis": {"state": "resolved" if status == "Patched" else "not_affected",
                                       "detail": f"Yocto cve-check: {status.lower()} in recipe {name} ({detail})"
                                       + (f": {iss['description']}" if iss.get("description") else ""),
                                       "source": f"vex:{fname}",
                                       **({"justification": "code_not_present"} if status == "Ignored" else {})}})
    return rules


def _hash_reason(want: dict[str, str], have: dict[str, str] | None) -> str | None:
    """Why a statement's hashes do not match the component's, or None when they agree."""
    if not have:
        return "the statement names hashes, and this scan has none for the component"
    common = sorted(set(want) & set(have))
    if not common:
        return "the statement's hashes use no algorithm this scan has for the component"
    for alg in common:
        if want[alg].lower() != have[alg].lower():
            return f"the statement's {alg} hash differs from the component's"
    return None


def apply_vex(findings: list, rules: list[dict[str, Any]], subjects: dict | None = None,
              skipped: list[dict[str, Any]] | None = None) -> int:
    """Apply the first matching decision to each affected reference.

    A statement whose product is the component but whose version or hashes differ is not applied, and is appended
    to ``skipped`` (when given) with the reason: an inherited triage is never applied silently.
    Rules made by vex_io.rules_from_entries are keyed by package URL and are strict: a statement that names no
    version, or whose hashes cannot be compared, is not carried over."""
    by_id: dict[str, list[dict]] = {}
    for rule in rules:
        by_id.setdefault(rule["id"], []).append(rule)
    result = []
    matched = 0
    subjects = subjects or {}
    reported: set[tuple] = set()

    def report(finding, ref, subject, rule, reason):
        if skipped is None:
            return
        key = (finding.id, ref, rule.get("source"), reason)
        if key in reported:
            return
        reported.add(key)
        skipped.append({"vulnerability": finding.id,
                        "component": (subject.purl if subject and subject.purl else ref),
                        "version": (subject.version if subject else None) or finding.version or None,
                        "source": rule.get("source"), "reason": reason})

    for finding in findings:
        active = []
        for ref in finding.affects or [finding.component]:
            subject = subjects.get(ref)
            version = (subject.version if subject else None) or finding.version
            applied = False
            for rule in by_id.get(finding.id, ()):
                if rule.get("skip_reason"):
                    report(finding, ref, subject, rule, rule["skip_reason"])
                    continue
                if rule.get("names_only"):
                    # Yocto cve-check: the recipe name is the only target the build states
                    name = (subject.name if subject else None) or finding.name or ""
                    if name.lower() not in rule["names"]:
                        continue
                elif rule.get("by_purl"):
                    if not subject or not subject.purl:
                        continue
                    target = rule["targets"].get(bare_purl(subject.purl))
                    if target is None:
                        continue
                    purl, versions, hashes = target
                    if not versions:
                        reason = "the statement names no version, so it cannot be matched to this component"
                    elif version != versions:
                        reason = f"the statement is for version {versions}; this component is {version or 'unversioned'}"
                    else:
                        reason = _hash_reason(hashes, subject.hashes) if hashes else None
                    if reason:
                        report(finding, ref, subject, rule, reason)
                        continue
                else:
                    target = rule["targets"].get(ref)
                    if target is None:
                        continue
                    purl, versions = target[0], target[1]
                    if purl and (not subject or purl != subject.purl):
                        continue
                    if versions and version not in versions:
                        report(finding, ref, subject, rule,
                               f"the statement is for version {sorted(versions)}; this component is {version}")
                        continue
                result.append(replace(finding, component=ref, affects=[ref],
                                      name=subject.name if subject else finding.name, version=version,
                                      analysis=dict(rule["analysis"])))
                matched += 1
                applied = True
                break
            if not applied:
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
