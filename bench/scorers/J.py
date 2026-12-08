"""Scorer for corpus J (weaknesses: Juliet binaries, hardening variants and deliberately vulnerable images).

Metrics (split = tuning or heldout; only the split's items are scored):

* ``J.cwes_meeting_bar``: CWEs (Juliet) with recall on bad binaries >= BAR_RECALL and false positives on good binaries
  <= BAR_FP_RATE. ``J.mcu_cwes_meeting_bar`` is the same restricted to the embedded-class architectures
  (armv7hf, mipsel). ``J.juliet_bad_recall`` and ``J.juliet_good_flag_rate`` are the aggregates behind them.
* ``J.planted_flaws_found`` (= ``J.planted_recall``): documented flaws that are visible statically and belong to a
  channel firmbom reports (credentials, secrets, hardening, vulnerabilities, configuration, weakness), and that
  firmbom reports. ``J.planted_credentials_found`` is the credentials channel alone. The per-channel recall is in the
  detail under ``planted_by_channel``.
* ``J.hardening_checksec_agreement``: per (program, feature) agreement between firmbom's hardening section and the
  checksec reading recorded in each truth file (checksec 2.6.0, Debian trixie). It covers the CWE binaries and the
  hardening-variant binaries. ``J.hardening_variant_agreement`` is the same over the hardening variants alone, where
  the flags differ in every mitigation. The disagreements are reported per property with examples in the detail.
* ``J.rules_over_fp_budget``: number of rules whose false-positive count on the split exceeds FP_BUDGET_SHARE of the
  Juliet binaries examined. The per-rule counts are in the detail.

firmbom's findings are read from scan.json: ``weaknesses.findings`` (``cwe`` and ``path``), ``configuration.findings``
(``path``, optional ``rule``), and the existing sections. The current firmbom has neither weakness nor configuration
sections, so those flaws count as misses (the honest baseline).

Matching and metric arithmetic live in ``_j_match.py`` and are unit tested in ``bench/tests/test_j.py``.
"""

from __future__ import annotations

import concurrent.futures
import json
from pathlib import Path
from typing import Any

from ..common import run_firmbom, runs_dir, split_of
from ..corpora.J import items as j_items
from ..scorecard import save_result
from ._j_match import (EMBEDDED_ARCHES, FIRMBOM_FEATURE, cwe_metrics, cwes_meeting_bar, flaw_found, fp_per_rule,
                       hardening_agreement, norm_cwe, planted_by_channel, planted_metrics)

CORPUS = "J"
VULNDB_DEFAULT = Path(r"D:\firmbom-work\tmp\vulndb-all.sqlite")


def _rel_in_item(firmbom_path: str) -> str:
    """Path inside a Juliet rootfs tar: firmbom prefixes the archive name ('rootfs.tar/usr/bin/x')."""
    p = firmbom_path.replace("\\", "/").lstrip("./")
    head, _, rest = p.partition("/")
    return rest if head.endswith(".tar") else p


def _weakness_preds(scan: dict, item: str) -> list[tuple[str, str, int]]:
    out = []
    for f in ((scan.get("weaknesses") or {}).get("findings") or []):
        cwe = norm_cwe(f.get("cwe"))
        path = f.get("path") or f.get("location") or f.get("file") or ""
        if cwe is not None and path:
            out.append((item, _rel_in_item(str(path)), cwe))
    return out


def _configuration_preds(scan: dict, item: str) -> list[tuple[str, str]]:
    out = []
    for f in ((scan.get("configuration") or {}).get("findings") or []):
        path = f.get("path") or f.get("location") or f.get("file") or ""
        if path:
            out.append((item, str(path).replace("\\", "/")))
    return out


def _hardening_missing(scan: dict, item: str) -> dict[tuple[str, str], set[str]]:
    out: dict[tuple[str, str], set[str]] = {}
    for b in ((scan.get("hardening") or {}).get("binaries") or []):
        feats = set()
        for m in b.get("missing", []):
            f = FIRMBOM_FEATURE.get(str(m).strip())
            if f:
                feats.add(f)
        out[(item, str(b.get("path", "")))] = feats
    return out


def _credentials(scan: dict) -> list[dict]:
    return [dict(f) for f in ((scan.get("credentials") or {}).get("findings") or [])]


def _vuln_components(scan: dict) -> set[str]:
    """Component names (``name``) and package URLs (``component``) of firmbom's vulnerability findings, lower-cased.
    A flaw expectation matches when its component is a substring of either."""
    comps: set[str] = set()
    for f in ((scan.get("vulnerabilities") or {}).get("findings") or []):
        for key in ("name", "component"):
            v = f.get(key)
            if isinstance(v, str) and v:
                comps.add(v.lower())
    return comps


def _run_scans(its, commit: str) -> dict[str, Path | None]:
    base = runs_dir(CORPUS, "firmbom", commit)

    def one(item):
        iid, img, _ = item
        out = base / iid
        if not (out / "scan.json").exists():
            run_firmbom(img, out, args=["--vulndb", str(VULNDB_DEFAULT)])
        return iid, (out if (out / "scan.json").exists() else None)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        return dict(ex.map(one, its))


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, Any]:
    its = [it for it in j_items() if split_of(CORPUS, it[0]) == split]
    if not its:
        raise RuntimeError(f"no {split} items for J; build the corpus first")
    truths = {iid: json.loads(tp.read_text(encoding="utf-8")) for iid, _, tp in its}
    juliet = [iid for iid, _, _ in its if truths[iid].get("kind") == "juliet"]
    hard_items = [iid for iid, _, _ in its if truths[iid].get("kind") == "juliet_hardening"]
    images = [iid for iid, _, _ in its if truths[iid].get("kind") == "planted_flaws"]

    if tool != "firmbom":
        raise RuntimeError("J scorer: only firmbom is supported")
    dirs = _run_scans(its, commit)

    weak: list[tuple[str, str, int]] = []
    cfg: list[tuple[str, str]] = []
    hard: dict[tuple[str, str], set[str]] = {}
    creds: dict[str, list[dict]] = {}
    vulns: dict[str, set[str]] = {}
    secrets: dict[str, list[dict]] = {}
    scans: dict[str, dict] = {}
    for iid, d in dirs.items():
        if d is None:
            continue
        scan = json.loads((d / "scan.json").read_text(encoding="utf-8"))
        scans[iid] = scan
        weak += _weakness_preds(scan, iid)
        cfg += _configuration_preds(scan, iid)
        hard.update(_hardening_missing(scan, iid))
        creds[iid] = _credentials(scan)
        vulns[iid] = _vuln_components(scan)
        secrets[iid] = list((scan.get("secrets") or {}).get("findings") or [])

    # --- Juliet CWE binaries: CWE detection
    cwe_rows: list[dict] = []
    all_rows: list[dict] = []
    for iid in juliet + hard_items:
        for b in truths[iid]["binaries"]:
            row = {"item": iid, "path": b["path"], "label": b["label"], "cwe": norm_cwe(b.get("cwe")),
                   "arch": b["arch"], "checksec": b.get("checksec"), "variant": b.get("variant", "cwe"),
                   "source": b.get("source")}
            all_rows.append(row)
            if row["label"] in ("bad", "good"):
                cwe_rows.append(row)
    per_cwe = cwe_metrics(cwe_rows, weak)
    other = per_cwe.pop("_other_cwe_predictions")["count"]
    meet = cwes_meeting_bar(per_cwe)
    meet_mcu = cwes_meeting_bar(per_cwe, arches=EMBEDDED_ARCHES)
    bad_total = sum(d["bad"] for d in per_cwe.values())
    bad_det = sum(d["bad_detected"] for d in per_cwe.values())
    good_total = sum(d["good"] for d in per_cwe.values())
    good_flag = sum(d["good_flagged"] for d in per_cwe.values())

    # --- hardening agreement (CWE binaries and hardening variants)
    juliet_set = set(juliet) | set(hard_items)
    fb_missing = {(iid, _rel_in_item(p)): feats for (iid, p), feats in hard.items() if iid in juliet_set}
    # an item without a scan says nothing about its hardening: it is left out of the agreement and listed
    unscanned = sorted(i for i, d in dirs.items() if d is None and i in juliet_set)
    scanned_rows = [r for r in all_rows if r["item"] not in set(unscanned)]
    agree = hardening_agreement(scanned_rows, fb_missing)
    var_rows = [r for r in scanned_rows if r["item"] in hard_items]
    agree_var = hardening_agreement(var_rows, fb_missing)
    examples: dict[str, list[dict]] = {}
    for dsg in agree["disagreements"]:
        ex = examples.setdefault(dsg["feature"], [])
        if len(ex) < 3:
            ex.append(dsg)

    # --- per-rule false positives on the Juliet CWE binaries (no planted flaws there, so every finding is unsupported)
    fp_counts: dict[str, int] = {}
    for k, d in per_cwe.items():
        if d["good_flagged"]:
            fp_counts[f"weakness:{k}"] = d["good_flagged"]
    for dsg in agree["disagreements"]:
        if dsg["firmbom_missing"] and not dsg["checksec_missing"]:
            key = f"hardening:{dsg['feature']}"
            fp_counts[key] = fp_counts.get(key, 0) + 1
    for iid in juliet + hard_items:
        for c in creds.get(iid, []):
            k = f"credentials:{c.get('issue', '?')}"
            fp_counts[k] = fp_counts.get(k, 0) + 1
        for s in secrets.get(iid, []):
            k = f"secrets:{s.get('kind', '?')}"
            fp_counts[k] = fp_counts.get(k, 0) + 1
    fp = fp_per_rule(fp_counts, len(all_rows))

    # --- planted-flaw images
    found: list[bool] = []
    flaw_rows: list[dict] = []
    scored_flaws: list[dict] = []
    for iid in images:
        for f in truths[iid]["flaws"]:
            ok = False
            if iid in scans:
                ok = flaw_found(f, creds.get(iid, []), vulns.get(iid, set()),
                                {k: v for k, v in hard.items() if k[0] == iid}, weak, iid,
                                configuration=[c for c in cfg if c[0] == iid])
            found.append(ok)
            scored_flaws.append(f)
            flaw_rows.append({"item": iid, "id": f["id"], "channel": f["channel"], "scored": f.get("scored", False),
                              "found": ok})
    pm = planted_metrics(scored_flaws, found)
    by_channel = planted_by_channel(scored_flaws, found)

    metrics = {
        "J.cwes_meeting_bar": float(meet),
        "J.mcu_cwes_meeting_bar": float(meet_mcu),
        "J.juliet_bad_recall": (bad_det / bad_total) if bad_total else None,
        "J.juliet_good_flag_rate": (good_flag / good_total) if good_total else None,
        "J.planted_flaws_found": pm["recall"],
        "J.planted_recall": pm["recall"],
        "J.planted_credentials_found": (pm["credentials_found"] / pm["credentials_scored"])
        if pm["credentials_scored"] else None,
        "J.hardening_checksec_agreement": agree["agreement"],
        "J.hardening_variant_agreement": agree_var["agreement"],
        "J.rules_over_fp_budget": float(len(fp["over_budget"])),
    }
    detail = {
        "items": {"juliet_cwe": len(juliet), "juliet_hardening": len(hard_items), "planted_images": len(images),
                  "cwe_binaries": len(cwe_rows), "hardening_binaries": len(var_rows)},
        "firmbom_missing_runs": [i for i, d in dirs.items() if d is None],
        "hardening_unscanned_items_excluded": unscanned,
        "per_cwe": per_cwe, "cwe_predictions_outside_truth": other,
        "hardening_agreement": {k: v for k, v in agree.items() if k not in ("disagreements",)},
        "hardening_variant_agreement": {k: v for k, v in agree_var.items() if k != "disagreements"},
        "hardening_disagreement_examples": examples,
        "fp_per_rule": fp, "planted": pm, "planted_recall_by_channel": by_channel, "planted_flaws": flaw_rows,
    }
    save_result(split, commit, "J", metrics, detail=detail)
    return metrics

