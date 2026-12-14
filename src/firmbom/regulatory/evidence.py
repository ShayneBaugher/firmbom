"""Evidence mapping: which scan facts bear on which controls, and what each fact says.

A rule reads one part of a scan (scan.json, the CycloneDX or SPDX document written beside it, and optional
VEX statements) and returns an outcome: ``met``, ``not_met``, ``manual`` (the scan cannot see this part; the
reason says what is missing) or ``not_applicable``. Every outcome cites the evidence it read: the field
path in scan.json, the count, and a few examples. A rule never reads the clock, the network or the
environment, so the same inputs always give the same outcome.

A control's status combines its rules with its judgement (see catalogue.py):

- any rule ``not_met`` gives ``not_met``;
- a ``scan`` control whose rules are all ``met`` (or not applicable) is ``met``;
- a ``partial`` or ``manual`` control whose rules pass, or that a rule cannot see, is ``manual``: it needs
  evidence firmbom cannot produce;
- a control whose rules are all not applicable is ``not_applicable``.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable

from ..sbomtools.quality import MINIMUM, assess_document

MET, NOT_MET, MANUAL, NOT_APPLICABLE = "met", "not_met", "manual", "not_applicable"
STATUSES = (MET, NOT_MET, MANUAL, NOT_APPLICABLE)
CLOSED_STATES = {"not_affected", "false_positive", "resolved", "resolved_with_pedigree"}


@dataclass
class Context:
    """What the rules may read. ``sbom`` is the parsed CycloneDX or SPDX document beside the scan, if any."""
    scan: dict
    scan_sha256: str
    sbom: dict | None = None
    sbom_name: str = "sbom.cdx.json"
    sbom_sha256: str | None = None
    vex: list[dict] = field(default_factory=list)  # parsed CycloneDX VEX documents supplied by the user
    vex_sha256: list[str] = field(default_factory=list)


@dataclass
class Evidence:
    id: str
    field: str
    value: Any = None
    examples: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "field": self.field, "value": self.value, "examples": list(self.examples)}


@dataclass
class Outcome:
    status: str
    summary: str
    evidence: list[Evidence]


RULES: dict[str, Callable[[Context], Outcome]] = {}
RULE_TITLES: dict[str, str] = {}


def rule(rid: str, title: str):
    def deco(fn: Callable[[Context], Outcome]):
        RULES[rid] = fn
        RULE_TITLES[rid] = title
        return fn
    return deco


def _ev(rid: str, fld: str, value: Any = None, examples: list[str] | None = None) -> Evidence:
    return Evidence(id=f"{rid}:{fld}", field=fld, value=value, examples=list(examples or [])[:5])


def _absent(rid: str, section: str, why: str) -> Outcome:
    return Outcome(MANUAL, why, [_ev(rid, f"{section} (absent from scan.json)", None)])


def _brief(f: dict) -> str:
    keys = [k for k in ("id", "rule", "kind", "severity", "component", "name", "path", "title") if f.get(k)]
    return " ".join(str(f[k]) for k in keys[:3]) or "(unnamed finding)"


def _count(xs: Any) -> int:
    return len(xs) if isinstance(xs, list) else 0


# --- the SBOM -------------------------------------------------------------------------------------------

@rule("sbom.components_present", "The scan recorded software components")
def _components_present(ctx: Context) -> Outcome:
    rid = "sbom.components_present"
    n = _count(ctx.scan.get("components"))
    ev = [_ev(rid, "components", n)]
    if n:
        return Outcome(MET, f"{n} components recorded", ev)
    return Outcome(NOT_MET, "no components recorded", ev)


@rule("sbom.machine_readable", "A machine-readable SBOM was written (CycloneDX or SPDX JSON)")
def _machine_readable(ctx: Context) -> Outcome:
    rid = "sbom.machine_readable"
    if ctx.sbom is None:
        return Outcome(MANUAL, "no CycloneDX or SPDX JSON document beside scan.json", [_ev(rid, ctx.sbom_name, None)])
    if ctx.sbom.get("bomFormat") == "CycloneDX":
        fmt = f"CycloneDX {ctx.sbom.get('specVersion', '')}".strip()
    elif str(ctx.sbom.get("spdxVersion", "")).startswith("SPDX-"):
        fmt = ctx.sbom["spdxVersion"]
    else:
        return Outcome(NOT_MET, "the SBOM beside scan.json is neither CycloneDX nor SPDX JSON",
                       [_ev(rid, ctx.sbom_name, ctx.sbom_sha256)])
    return Outcome(MET, f"{fmt} document present", [_ev(rid, ctx.sbom_name, ctx.sbom_sha256, [fmt])])


@rule("sbom.ntia_minimum", "The SBOM states the NTIA minimum elements for every component")
def _ntia(ctx: Context) -> Outcome:
    rid = "sbom.ntia_minimum"
    if ctx.sbom is None:
        return Outcome(MANUAL, "NTIA elements cannot be checked without the SBOM document", [_ev(rid, ctx.sbom_name, None)])
    r = assess_document(ctx.sbom)
    counts = {k: r["elements"][k]["present"] for k in MINIMUM}
    ex = [f"{k}: {len(v)} component(s), e.g. {', '.join(v[:3])}" for k, v in r["missing"].items() if k in MINIMUM]
    ev = [_ev(rid, f"{ctx.sbom_name}: components with each minimum element", counts, ex),
          _ev(rid, f"{ctx.sbom_name}: document author and timestamp", r["document"])]
    if r["meets_ntia_minimum"]:
        return Outcome(MET, f"all {r['components']} components and the document meet the NTIA minimum", ev)
    return Outcome(NOT_MET, f"{r['components_meeting_minimum']} of {r['components']} components meet the NTIA minimum", ev)


@rule("sbom.hashes_present", "Every component carries a SHA-256 hash")
def _hashes(ctx: Context) -> Outcome:
    rid = "sbom.hashes_present"
    comps = ctx.scan.get("components")
    if not isinstance(comps, list) or not comps:
        return _absent(rid, "components", "no components to check")
    lacking = [c.get("name") or c.get("bom-ref") or "?" for c in comps if not (c.get("hashes") or {}).get("SHA-256")]
    ev = [_ev(rid, "components[].hashes.SHA-256", f"{len(comps) - len(lacking)}/{len(comps)}", [str(x) for x in lacking])]
    if lacking:
        return Outcome(NOT_MET, f"{len(lacking)} of {len(comps)} components have no SHA-256 hash", ev)
    return Outcome(MET, f"all {len(comps)} components have a SHA-256 hash", ev)


# --- vulnerabilities ------------------------------------------------------------------------------------

@rule("vuln.matching_run", "Components were matched against vulnerability data")
def _matching_run(ctx: Context) -> Outcome:
    rid = "vuln.matching_run"
    v = ctx.scan.get("vulnerabilities")
    if not v:
        return _absent(rid, "vulnerabilities", "vulnerability matching was not run for this scan (no vulnerability database was used)")
    s = v.get("summary") or {}
    db = v.get("database") or {}
    ev = [_ev(rid, "vulnerabilities.database", len(db), [f"{k} = {db[k]}" for k in sorted(db)]),
          _ev(rid, "vulnerabilities.summary.components", s.get("components")),
          _ev(rid, "vulnerabilities.summary.unversioned", s.get("unversioned"))]
    return Outcome(MET, f"{s.get('components', 0)} components matched against {len(db)} data sources, "
                        f"{s.get('findings', 0)} findings", ev)


@rule("vuln.kev_open", "No known exploited vulnerability is open without a closing decision")
def _kev_open(ctx: Context) -> Outcome:
    rid = "vuln.kev_open"
    v = ctx.scan.get("vulnerabilities")
    if not v:
        return _absent(rid, "vulnerabilities", "vulnerability matching was not run, so known exploited vulnerabilities were not checked")
    kev = [f for f in v.get("findings") or [] if f.get("kev")]
    still_open = [f for f in kev if (f.get("analysis") or {}).get("state") not in CLOSED_STATES]
    ex_all = [f"{f.get('id')} in {f.get('name')} {f.get('version') or ''}".strip() for f in kev]
    ex_open = [f"{f.get('id')} in {f.get('name')} {f.get('version') or ''}".strip() for f in still_open]
    ev = [_ev(rid, "vulnerabilities.findings[kev]", len(kev), ex_all),
          _ev(rid, "vulnerabilities.findings[kev, no closing VEX state]", len(still_open), ex_open)]
    if still_open:
        return Outcome(NOT_MET, f"{len(still_open)} known exploited vulnerabilities are open", ev)
    if kev:
        return Outcome(MET, f"{len(kev)} known exploited findings, all with a closing decision", ev)
    return Outcome(MET, "no known exploited vulnerability matched", ev)


@rule("vuln.unreviewed_high", "Critical and high findings have a triage decision")
def _unreviewed(ctx: Context) -> Outcome:
    rid = "vuln.unreviewed_high"
    v = ctx.scan.get("vulnerabilities")
    if not v:
        return _absent(rid, "vulnerabilities", "vulnerability matching was not run")
    high = [f for f in v.get("findings") or [] if f.get("severity") in ("critical", "high")]
    no_decision = [f for f in high if not (f.get("analysis") or {}).get("state")]
    ev = [_ev(rid, "vulnerabilities.findings[critical|high]", len(high)),
          _ev(rid, "vulnerabilities.findings[critical|high, no analysis.state]", len(no_decision),
              [f"{f.get('id')} in {f.get('name')}" for f in no_decision])]
    if no_decision:
        # firmbom never judges a finding closed on its own; a person or a VEX document must do that
        return Outcome(MANUAL, f"{len(no_decision)} of {len(high)} critical or high findings have no triage decision", ev)
    return Outcome(MET, f"all {len(high)} critical or high findings have a triage decision", ev)


@rule("vuln.remediation_available", "Each vulnerable component has a fixed version to move to")
def _remediation(ctx: Context) -> Outcome:
    rid = "vuln.remediation_available"
    v = ctx.scan.get("vulnerabilities")
    if not v:
        return _absent(rid, "vulnerabilities", "vulnerability matching was not run")
    rem = [r for r in v.get("remediation") or [] if r.get("vulnerabilities")]
    no_fix = [r for r in rem if not r.get("upgrade_to")]
    ev = [_ev(rid, "vulnerabilities.remediation[].vulnerabilities", len(rem)),
          _ev(rid, "vulnerabilities.remediation[] with no upgrade_to", len(no_fix),
              [f"{r.get('name')} {r.get('version') or ''}".strip() for r in no_fix])]
    if not rem:
        return Outcome(MET, "no vulnerable component", ev)
    if no_fix:
        return Outcome(MANUAL, f"{len(no_fix)} vulnerable components have no fixed version to move to", ev)
    return Outcome(MET, f"all {len(rem)} vulnerable components have a fixed version", ev)


@rule("vex.statements_supplied", "VEX triage statements were supplied for the findings")
def _vex(ctx: Context) -> Outcome:
    rid = "vex.statements_supplied"
    if not ctx.vex:
        return Outcome(MANUAL, "no VEX document supplied (use --vex)", [_ev(rid, "vex (not supplied)", None)])
    states: Counter = Counter()
    for doc in ctx.vex:
        for vu in doc.get("vulnerabilities") or []:
            st = (vu.get("analysis") or {}).get("state")
            if st:
                states[st] += 1
    total = sum(states.values())
    ev = [_ev(rid, "vex statements by analysis.state", dict(sorted(states.items())), list(ctx.vex_sha256))]
    if total:
        return Outcome(MET, f"{total} VEX statements supplied", ev)
    return Outcome(NOT_MET, "the VEX document supplied has no analysis statements", ev)


@rule("weakness.none_found", "The weakness audit ran and found no weakness")
def _weakness(ctx: Context) -> Outcome:
    rid = "weakness.none_found"
    w = ctx.scan.get("weaknesses")
    findings = (w or {}).get("findings") or []
    if findings:
        ex = [_brief(f) for f in findings]
        return Outcome(NOT_MET, f"{len(findings)} weakness findings", [_ev(rid, "weaknesses.findings", len(findings), ex)])
    skipped = ((w or {}).get("analysis") or {}).get("binaries_skipped_budget") or 0
    if skipped:
        # the binary analysis stopped at its budget: no finding in what it read says nothing about the rest
        return Outcome(MANUAL, f"no weakness findings, but {skipped} binaries were not analysed (budget)",
                       [_ev(rid, "weaknesses.analysis.binaries_skipped_budget", skipped,
                            list((w.get("analysis") or {}).get("skipped_examples") or []))])
    if ctx.scan.get("configuration"):
        return Outcome(MET, "no weakness findings; the weakness audit ran",
                       [_ev(rid, "weaknesses.findings", 0), _ev(rid, "configuration.rules", ctx.scan["configuration"].get("rules"))])
    return _absent(rid, "weaknesses and configuration", "the weakness audit did not run")


# --- device configuration, credentials, secrets, binaries ------------------------------------------------

@rule("config.no_high_findings", "No high or critical configuration finding")
def _config(ctx: Context) -> Outcome:
    rid = "config.no_high_findings"
    c = ctx.scan.get("configuration")
    if not c:
        return _absent(rid, "configuration", "the configuration audit did not run")
    findings = c.get("findings") or []
    bad = [f for f in findings if f.get("severity") in ("high", "critical")]
    ev = [_ev(rid, "configuration.rules", c.get("rules")),
          _ev(rid, "configuration.findings[high|critical]", len(bad), [_brief(f) for f in bad]),
          _ev(rid, "configuration.findings[all]", len(findings))]
    if bad:
        return Outcome(NOT_MET, f"{len(bad)} high or critical configuration findings", ev)
    return Outcome(MET, f"{c.get('rules', 0)} configuration rules run; no high or critical finding", ev)


@rule("cred.no_default_accounts", "No default or weak login credentials were found")
def _credentials(ctx: Context) -> Outcome:
    rid = "cred.no_default_accounts"
    cr = ctx.scan.get("credentials")
    if not cr:
        return _absent(rid, "credentials", "the credential audit did not run")
    s = cr.get("summary") or {}
    high = [f for f in cr.get("findings") or [] if f.get("severity") == "high"]
    ev = [_ev(rid, "credentials.summary.high", s.get("high", 0), [_brief(f) for f in high]),
          _ev(rid, "credentials.summary.login_accounts", s.get("login_accounts", 0))]
    if int(s.get("high") or 0) or high:
        return Outcome(NOT_MET, f"{s.get('high') or len(high)} high-severity credential findings", ev)
    return Outcome(MET, f"credentials audited; {s.get('login_accounts', 0)} login accounts; no high-severity finding", ev)


@rule("secrets.none_found", "No hard-coded secret was found in the image")
def _secrets(ctx: Context) -> Outcome:
    rid = "secrets.none_found"
    sec = ctx.scan.get("secrets")
    if sec is None:
        # scan.json writes this section only when it has findings, so an absent section does not tell a
        # clean scan apart from a scan that did not look for secrets
        return _absent(rid, "secrets",
                       "the secret scan reported nothing or did not run; scan.json omits the section when empty")
    findings = sec.get("findings") or []
    by_kind = (sec.get("summary") or {}).get("by_kind") or {}
    ex = [f"{f.get('kind')} in {f.get('path')}" for f in findings]
    ev = [_ev(rid, "secrets.findings", len(findings), ex), _ev(rid, "secrets.summary.by_kind", by_kind)]
    if findings:
        return Outcome(NOT_MET, f"{len(findings)} secret findings", ev)
    return Outcome(MET, "no secret found", ev)


@rule("hardening.exploit_mitigations", "Every program has NX and full RELRO")
def _hardening(ctx: Context) -> Outcome:
    rid = "hardening.exploit_mitigations"
    h = ctx.scan.get("hardening")
    if not h:
        return _absent(rid, "hardening", "no ELF program was analysed for hardening")
    p = h.get("programs") or {}
    total = p.get("total") or 0
    if not total:
        return _absent(rid, "hardening.programs", "no ELF program was analysed for hardening")
    ev = [_ev(rid, "hardening.programs.total", total),
          _ev(rid, "hardening.programs.nx", p.get("nx")),
          _ev(rid, "hardening.programs.relro_full", p.get("relro_full")),
          _ev(rid, "hardening.programs (pie, canary: reported, not required)",
              {"pie": p.get("pie"), "canary": p.get("canary")},
              [f"{w.get('path')} missing {', '.join(w.get('missing') or [])}" for w in h.get("weakest_programs") or []])]
    if p.get("nx") == total and p.get("relro_full") == total:
        return Outcome(MET, f"NX and full RELRO in all {total} programs", ev)
    return Outcome(NOT_MET, f"NX {p.get('nx')}/{total}, full RELRO {p.get('relro_full')}/{total}", ev)


# --- evaluation -------------------------------------------------------------------------------------------

def evaluate_control(control: dict, ctx: Context) -> dict[str, Any]:
    """One control's result: its status, the automated rule outcomes, and the evidence they cite."""
    outcomes = [(rid, RULES[rid](ctx)) for rid in control["rules"]]
    scan_statuses = [o.status for _, o in outcomes]
    judgement = control["judgement"]
    if not outcomes:
        status, scan_result = MANUAL, MANUAL
    else:
        if NOT_MET in scan_statuses:
            scan_result = NOT_MET
        elif all(s == NOT_APPLICABLE for s in scan_statuses):
            scan_result = NOT_APPLICABLE
        elif all(s in (MET, NOT_APPLICABLE) for s in scan_statuses) and MET in scan_statuses:
            scan_result = MET
        else:
            scan_result = MANUAL
        if scan_result == NOT_MET:
            status = NOT_MET
        elif scan_result == NOT_APPLICABLE:
            status = NOT_APPLICABLE
        elif scan_result == MET and judgement == "scan":
            status = MET
        else:
            status = MANUAL
    return {
        "id": control["id"], "clause": control["clause"], "title": control["title"],
        "requirement": control["requirement"], "judgement": judgement,
        "status": status, "scan_result": scan_result, "automated": bool(outcomes),
        "manual_evidence": control["manual_evidence"],
        "rules": [{"id": rid, "title": RULE_TITLES[rid], "status": o.status, "summary": o.summary,
                   "evidence": [e.as_dict() for e in o.evidence]} for rid, o in outcomes],
    }


def evaluate(catalogue: dict, ctx: Context) -> dict[str, Any]:
    """All controls of one framework, in catalogue order, with a count per status."""
    controls = [evaluate_control(c, ctx) for c in catalogue["controls"]]
    counts = Counter(c["status"] for c in controls)
    return {
        "controls": controls,
        "counts": {s: counts.get(s, 0) for s in STATUSES},
        "automated": sum(1 for c in controls if c["automated"]),
        "manual_only": sum(1 for c in controls if not c["automated"]),
    }
