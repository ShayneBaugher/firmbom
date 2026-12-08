"""Corpus J matching logic, independent of firmbom (no firmbom import) and of any baseline tool.

Inputs are normalised records built by ``bench/scorers/J.py`` from the truth files and from firmbom's ``scan.json``:

* weakness predictions: ``(item, path, cwe)`` where ``cwe`` is an integer (``CWE-121`` and ``121`` both normalise);
* hardening predictions: ``{(item, path): {feature, ...}}`` with features ``NX``, ``PIE``, ``RELRO``, ``canary``,
  ``FORTIFY`` (the features firmbom lists as missing for a program);
* checksec readings: the reference hardening per binary, from the truth file (run in the builder image at build time);
* credential and vulnerability predictions for the planted-flaw images.

Paths are compared by their path inside the item: ``rel`` matches a firmbom path when the firmbom path equals it or
ends with ``/`` + it (firmbom prefixes the image or archive name).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable

HARDENING_FEATURES = ("NX", "PIE", "RELRO", "canary", "FORTIFY")
# firmbom's wording for a missing feature -> feature name
FIRMBOM_FEATURE = {
    "NX": "NX", "nx": "NX",
    "PIE": "PIE", "pie": "PIE",
    "full RELRO": "RELRO", "partial RELRO": "RELRO", "no RELRO": "RELRO", "RELRO": "RELRO",
    "canary": "canary", "stack canary": "canary",
    "FORTIFY": "FORTIFY", "fortify": "FORTIFY",
}

# Per-CWE bar (J.cwes_meeting_bar): recall on bad binaries at least BAR_RECALL and false positives on good binaries
# at most BAR_FP_RATE. The mcu variant counts only the embedded-class architectures (armv7hf and mipsel).
BAR_RECALL = 0.5
BAR_FP_RATE = 0.10
EMBEDDED_ARCHES = ("armv7hf", "mipsel")
# false-positive budget per rule: the FP count for one rule may not exceed this share of the binaries examined
FP_BUDGET_SHARE = 0.01


def norm_cwe(value) -> int | None:
    """``121``, ``"121"``, ``"CWE-121"``, ``"CWE121"`` -> 121; anything else -> None."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    s = str(value).strip().upper().replace("CWE-", "").replace("CWE", "").strip()
    return int(s) if s.isdigit() else None


def path_matches(firmbom_path: str, rel: str) -> bool:
    p = firmbom_path.replace("\\", "/").lstrip("./")
    r = rel.lstrip("/")
    return p == r or p.endswith("/" + r)


def feature_of(firmbom_missing: str) -> str | None:
    return FIRMBOM_FEATURE.get(firmbom_missing.strip()) or FIRMBOM_FEATURE.get(firmbom_missing.strip().lower())


def checksec_missing(reading: dict) -> set[str]:
    """Features checksec reports as absent. A missing key or an error reading gives no feature (not compared)."""
    out: set[str] = set()
    if not reading or "error" in reading:
        return out
    if str(reading.get("nx", "")).lower() == "no":
        out.add("NX")
    if str(reading.get("pie", "")).lower() == "no":
        out.add("PIE")
    if str(reading.get("relro", "")).lower() != "full" and reading.get("relro") is not None:
        out.add("RELRO")
    if str(reading.get("canary", "")).lower() == "no":
        out.add("canary")
    fortify_able = str(reading.get("fortify-able", "0"))
    if fortify_able not in ("0", "") and str(reading.get("fortify_source", "")).lower() == "no":
        out.add("FORTIFY")
    return out


def checksec_compared(reading: dict) -> set[str]:
    """The features checksec gave a definite answer for."""
    if not reading or "error" in reading:
        return set()
    feats = {"NX", "PIE", "RELRO", "canary"}
    if str(reading.get("fortify-able", "0")) not in ("0", ""):
        feats.add("FORTIFY")
    return feats


def cwe_metrics(truth: Iterable[dict], predictions: Iterable[tuple[str, str, int]]) -> dict[str, dict]:
    """Per-CWE detection on the Juliet binaries.

    ``truth``: dicts with ``item``, ``path``, ``label`` ("bad"/"good"), ``cwe`` (int), ``arch``.
    ``predictions``: ``(item, path, cwe)`` for each weakness firmbom reports on a binary.

    For a CWE X: recall = bad binaries of X on which X is predicted / bad binaries of X; the false-positive rate =
    good binaries of X on which X is predicted / good binaries of X. A prediction of another CWE on a binary does not
    count for X (it is recorded under ``other_cwe_predictions``).
    """
    predicted: dict[tuple[str, str], set[int]] = defaultdict(set)
    for item, path, cwe in predictions:
        if cwe is not None:
            predicted[(item, path)].add(cwe)
    per: dict[int, dict] = {}
    other = 0
    for t in truth:
        key = (t["item"], t["path"])
        cwe = t["cwe"]
        d = per.setdefault(cwe, {"bad": 0, "bad_detected": 0, "good": 0, "good_flagged": 0, "arches": {}})
        hit = cwe in predicted.get(key, set())
        if t["label"] == "bad":
            d["bad"] += 1
            d["bad_detected"] += int(hit)
        else:
            d["good"] += 1
            d["good_flagged"] += int(hit)
        arch = t.get("arch", "?")
        a = d["arches"].setdefault(arch, {"bad": 0, "bad_detected": 0, "good": 0, "good_flagged": 0})
        a["bad" if t["label"] == "bad" else "good"] += 1
        if t["label"] == "bad":
            a["bad_detected"] += int(hit)
        else:
            a["good_flagged"] += int(hit)
    for (item, path), cwes in predicted.items():
        other += len([c for c in cwes if c not in per])
    out: dict[str, dict] = {}
    for cwe, d in sorted(per.items()):
        recall = d["bad_detected"] / d["bad"] if d["bad"] else None
        fp = d["good_flagged"] / d["good"] if d["good"] else None
        out[f"CWE{cwe}"] = {**d, "recall": recall, "fp_rate": fp,
                            "meets_bar": bool(recall is not None and fp is not None and recall >= BAR_RECALL
                                              and fp <= BAR_FP_RATE)}
    out["_other_cwe_predictions"] = {"count": other}
    return out


def cwes_meeting_bar(per_cwe: dict[str, dict], arches: Iterable[str] | None = None) -> int:
    """Number of CWEs meeting the bar. With ``arches``, the counts and rates are restricted to those architectures."""
    n = 0
    for k, d in per_cwe.items():
        if k.startswith("_"):
            continue
        src = d if arches is None else _restrict(d, set(arches))
        if src["bad"] == 0 or src["good"] == 0:
            continue
        recall = src["bad_detected"] / src["bad"]
        fp = src["good_flagged"] / src["good"]
        if recall >= BAR_RECALL and fp <= BAR_FP_RATE:
            n += 1
    return n


def _restrict(d: dict, arches: set[str]) -> dict:
    out = {"bad": 0, "bad_detected": 0, "good": 0, "good_flagged": 0}
    for a, v in d.get("arches", {}).items():
        if a in arches:
            for k in out:
                out[k] += v.get(k, 0)
    return out


def hardening_agreement(truth: Iterable[dict], firmbom: dict[tuple[str, str], set[str]]) -> dict:
    """Agreement between firmbom's per-program missing features and checksec's readings.

    ``truth``: dicts with ``item``, ``path``, ``arch`` and ``checksec`` (the stored reading).
    ``firmbom``: ``{(item, path): set of missing features}``; a program not in the dict has no missing features, which
    is what firmbom's hardening section says about it.

    Each (program, feature) pair where checksec gives a definite answer is compared. A disagreement is a pair where
    the two sides say different things about whether the feature is missing.
    """
    compared = 0
    agree = 0
    disagree: list[dict] = []
    per_feature: dict[str, dict[str, int]] = {f: {"compared": 0, "disagree": 0} for f in HARDENING_FEATURES}
    for t in truth:
        reading = t.get("checksec") or {}
        feats = checksec_compared(reading)
        ck_missing = checksec_missing(reading)
        fb_missing = firmbom.get((t["item"], t["path"]), set())
        for f in sorted(feats):
            compared += 1
            per_feature[f]["compared"] += 1
            a = f in ck_missing
            b = f in fb_missing
            if a == b:
                agree += 1
            else:
                per_feature[f]["disagree"] += 1
                disagree.append({"item": t["item"], "path": t["path"], "arch": t.get("arch"), "feature": f,
                                 "checksec_missing": a, "firmbom_missing": b})
    return {"compared": compared, "agree": agree, "disagree": len(disagree),
            "agreement": (agree / compared) if compared else None,
            "per_feature": per_feature, "disagreements": disagree}


def flaw_found(flaw: dict, cred_findings: list[dict], vuln_components: set[str],
               hardening: dict[tuple[str, str], set[str]], weaknesses: list[tuple[str, str, int]],
               image_item: str, configuration: list[tuple[str, str]] | None = None) -> bool:
    """Whether firmbom reports a documented flaw.

    ``cred_findings``: ``{"path": str or None, "issue": str}`` (path derived from the issue, as the L scorer does).
    ``vuln_components``: lower-cased component names with at least one vulnerability finding.
    ``hardening``: ``{(item, path): missing features}``.
    ``weaknesses``: ``(item, path, cwe)``.
    ``configuration``: ``(item, path)`` for each configuration finding (scan.json ``configuration.findings``).
    """
    ch = flaw.get("channel")
    exp = flaw.get("expect") or {}
    if ch == "configuration":
        # a configuration finding on any file that carries the setting
        evidence = flaw.get("evidence") or []
        return any(item == image_item and path_matches(p, ev)
                   for item, p in (configuration or []) for ev in evidence)
    if ch == "credentials":
        needle = exp.get("issue_contains", "password").lower()
        return any(needle in str(f.get("issue", "")).lower() for f in cred_findings)
    if ch == "vulnerabilities":
        comp = exp.get("component", "").lower()
        return any(comp and comp in c for c in vuln_components)
    if ch == "hardening":
        path = exp.get("path")
        want = set(exp.get("missing_any", []))
        if not want:
            return False
        for (item, p), missing in hardening.items():
            if item == image_item and path_matches(p, path) and (missing & want):
                return True
        return False
    if ch == "weakness":
        path = exp.get("path")
        cwe = norm_cwe(exp.get("cwe"))
        return any(item == image_item and path_matches(p, path) and c == cwe for item, p, c in weaknesses)
    return False


def planted_metrics(flaws: list[dict], found: list[bool]) -> dict:
    scored = [(f, ok) for f, ok in zip(flaws, found) if f.get("scored")]
    n = len(scored)
    hit = sum(1 for _, ok in scored if ok)
    creds = [(f, ok) for f, ok in scored if f.get("channel") == "credentials"]
    return {"scored": n, "found": hit,
            "recall": (hit / n) if n else None,
            "credentials_scored": len(creds),
            "credentials_found": sum(1 for _, ok in creds if ok),
            "missed": [f["id"] for f, ok in scored if not ok]}


def planted_by_channel(flaws: list[dict], found: list[bool]) -> dict[str, dict]:
    """Recall per channel over the scored flaws (channel -> scored, found, recall)."""
    out: dict[str, dict] = {}
    for f, ok in zip(flaws, found):
        if not f.get("scored"):
            continue
        d = out.setdefault(f.get("channel", "?"), {"scored": 0, "found": 0, "recall": None, "missed": []})
        d["scored"] += 1
        d["found"] += int(ok)
        if not ok:
            d["missed"].append(f["id"])
    for d in out.values():
        d["recall"] = d["found"] / d["scored"] if d["scored"] else None
    return out


def fp_per_rule(counts: dict[str, int], binaries_examined: int) -> dict:
    """Per-rule false-positive counts and the rules over the budget (FP_BUDGET_SHARE of the binaries examined)."""
    budget = FP_BUDGET_SHARE * binaries_examined
    over = {r: n for r, n in counts.items() if n > budget}
    return {"counts": dict(sorted(counts.items())), "budget": budget, "over_budget": over}
