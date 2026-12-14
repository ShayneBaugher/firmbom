"""Binary hardening: per-executable mitigations (NX, PIE, RELRO, canary ...) and the policy check on them."""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..analyze.facts import FactCache
from ..extract.engine import Tree


def hardening_overview(tree: Tree, facts: FactCache, file_owner: dict[str, str], names: dict[str, str]) -> dict[str, Any]:
    """Exploit mitigations over the image's ELF programs and libraries (checksec semantics), and the programs
    missing the basic ones, with the component that owns each."""
    rows = []
    for n in tree.nodes:
        if n.kind != "file" or n.fmt != "elf" or n.extracted:
            continue
        ef = facts.elf(n) or {}
        h = ef.get("hardening")
        if h:
            rows.append((n.path, ef.get("type") == "exec" or bool(ef.get("interp")), h, ef.get("arch")))
    # the image's own architectures: a co-processor's firmware ELF (a GPU or DSP image) is not a program
    arches = Counter(r[3] for r in rows)
    top = max(arches.values()) if arches else 0
    excluded = {str(a or "unknown"): n for a, n in sorted(arches.items(), key=lambda x: str(x[0])) if n * 10 < top}
    rows = [(p, prog, h) for p, prog, h, a in rows if arches[a] * 10 >= top]
    if not rows:
        return {}
    out: dict[str, Any] = {}
    if excluded:  # disclosed: these binaries are outside the summary and the policy
        out["excluded_architectures"] = excluded
    for label, pick in (("programs", True), ("libraries", False)):
        sel = [h for _p, prog, h in rows if prog == pick]
        if not sel:
            continue
        t = {"total": len(sel), "nx": sum(1 for h in sel if h.get("nx")),
             "relro_full": sum(1 for h in sel if h.get("relro") == "full"),
             "relro_partial": sum(1 for h in sel if h.get("relro") == "partial"),
             "canary": sum(1 for h in sel if h.get("canary")), "fortify": sum(1 for h in sel if h.get("fortify")),
             "textrel": sum(1 for h in sel if h.get("textrel")),
             "insecure_rpath": sum(1 for h in sel if h.get("insecure_rpath"))}
        # "unknown": the binary cannot tell (no PT_GNU_STACK, a stripped static program, the C library itself)
        unknown = {k: sum(1 for h in sel if k in h and h[k] is None) for k in ("nx", "canary", "fortify")}
        if any(unknown.values()):
            t["unknown"] = {k: v for k, v in unknown.items() if v}
        if pick:
            t["pie"] = sum(1 for h in sel if h.get("pie"))
            t["static"] = sum(1 for h in sel if h.get("static"))
        out[label] = t
    weak, binaries = [], []
    for path, prog, h in sorted(rows):
        ref = file_owner.get(path)
        comp = names.get(ref) if ref else None
        missing, unknown = mitigation_status(h, prog)
        if missing or unknown:
            binaries.append({"path": path, "kind": "program" if prog else "library", "component": comp,
                             "missing": missing, **({"unknown": unknown} if unknown else {})})
        if not prog:
            continue
        basic = [m for m in missing if m in ("NX", "PIE", "RELRO", "canary", "insecure RPATH")]
        if len(basic) >= 2 or "NX" in basic or "insecure RPATH" in basic:
            weak.append({"path": path, "component": comp, "missing": basic})
    out["weakest_programs"] = weak[:500]
    out["weak_programs"] = len(weak)
    # every binary lacking a mitigation (or unable to show one), for per-binary findings; the list is capped for
    # display, so the policy counts come from ``missing_combinations``, over every binary
    out["binaries"] = binaries[:MAX_HARDENING_ROWS]
    if len(binaries) > MAX_HARDENING_ROWS:
        out["binaries_truncated"] = len(binaries)
    combos = Counter((b["kind"], tuple(b["missing"])) for b in binaries if b["missing"])
    out["missing_combinations"] = [{"kind": k, "missing": list(m), "count": n}
                                   for (k, m), n in sorted(combos.items())]
    return out


MAX_HARDENING_ROWS = 20000


# --require-hardening names -> the label mitigation_status() reports when a binary lacks it
HARDENING_REQUIREMENTS = {"nx": "NX", "pie": "PIE", "relro": "RELRO", "full-relro": "full RELRO", "canary": "canary",
                          "fortify": "FORTIFY", "no-textrel": "TEXTREL", "no-rpath": "insecure RPATH"}


def mitigation_status(h: dict[str, Any], program: bool) -> tuple[list[str], list[str]]:
    """The mitigations one binary lacks, and those it cannot show (checksec semantics; PIE for programs only,
    a library is position independent by construction). FORTIFY "missing" can also mean no fortifiable call."""
    missing: list[str] = []
    unknown: list[str] = []

    def put(label: str, ok: bool | None) -> None:
        if ok is None:
            unknown.append(label)
        elif not ok:
            missing.append(label)
    put("NX", h.get("nx"))
    if program and h.get("pie") is not None:
        put("PIE", h["pie"])
    relro = h.get("relro")
    put("RELRO", relro != "none" if relro else None)
    if relro == "partial":
        missing.append("full RELRO")
    put("canary", h.get("canary"))
    put("FORTIFY", h.get("fortify"))
    if h.get("textrel"):
        missing.append("TEXTREL")
    if h.get("insecure_rpath"):
        missing.append("insecure RPATH")
    return missing, unknown


def hardening_violations(hardening: dict[str, Any], required: list[str]) -> list[dict[str, Any]]:
    """Binaries that break a --require-hardening policy: a required mitigation is missing (unknown never fails).
    "pie" applies to programs only; the rest to programs and libraries."""
    labels = {HARDENING_REQUIREMENTS[r] for r in required}
    if "full RELRO" in labels:  # no RELRO at all is not full RELRO either
        labels.add("RELRO")
    bad = []
    for b in hardening.get("binaries", []):
        hit = [m for m in b["missing"] if m in labels]
        if hit:
            bad.append({"path": b["path"], "component": b.get("component"), "missing": hit})
    return bad


def hardening_violation_count(hardening: dict[str, Any], required: list[str]) -> int:
    """How many binaries break the policy, over every binary (not only the listed ones). A result without the
    per-combination counts (an older scan.json) is counted from its list."""
    combos = hardening.get("missing_combinations")
    if combos is None:
        return len(hardening_violations(hardening, required))
    labels = {HARDENING_REQUIREMENTS[r] for r in required}
    if "full RELRO" in labels:
        labels.add("RELRO")
    return sum(c["count"] for c in combos if labels & set(c["missing"]))
