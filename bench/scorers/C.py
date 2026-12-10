"""Corpus C scorer: does the tool identify the statically linked library, its exact version and its minor release,
and how many components does it report that are not there?

``score(split, commit, tool)``: runs the tool on the split's items when no run exists yet, matches its components
against the truth of each item (bench/scorers/_c_match.py) and saves metrics with bench.scorecard.save_result:

- firmbom: ``C.found_recall``, ``C.exact_version``, ``C.minor_version``, ``C.false_components_per_100``; the
  thresholds file names two of them ``C.component_recall`` and ``C.false_per_100_binaries``, so the same values are
  saved under those names too. Per-library, per-architecture and per-optimisation breakdowns go to the detail.
  ``C.duplicate_components_per_100`` (reported, not a threshold gate) counts, per 100 binaries, the components
  reported without a version whose library the same scan also reports with one (``_c_match.unversioned_duplicates``).
- a baseline tool (``cve-bin-tool``, see _c_baseline.py): the same metrics named ``C.<tool>.*`` in ``C-<tool>.json``.

firmbom's output is read from its scan.json only (components). This module does not import firmbom.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from bench import common
from bench.corpora import C as corpus
from bench.scorecard import save_result
from bench.scorers._c_match import (aggregate, score_item, canon_name, component_canons, exact_version,
                                    is_neutral)
from bench.scorers import _measure as ms

CORPUS = "C"
BASELINES = ("cve-bin-tool",)
BENCH = Path(__file__).resolve().parent


def _firmbom_components(out: Path) -> list[dict[str, Any]]:
    scan = out / "scan.json"
    if not scan.exists():
        return []
    doc = json.loads(scan.read_text(encoding="utf-8"))
    comps = []
    for c in doc.get("components") or []:
        comps.append({"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl"),
                      "cpe": c.get("cpe"), "type": c.get("type"), "confidence": c.get("confidence"),
                      "borrowed": "firmbom:embedded_in" in (c.get("properties") or {}),
                      "contains": list(c.get("contains") or [])})
    return comps


def _analyse(item: str, truth: dict[str, Any], comps: list[dict[str, Any]]) -> tuple[str | None, list[dict[str, Any]]]:
    """M2 and M4 for one item. Returns (cause of the miss or None when the exact version is found, labelled
    components). A miss is any item whose library is not reported at its exact version: either not reported, or
    reported with another version (one cause each)."""
    lib = canon_name(truth["library"])
    ver = truth["version"]
    matches = [c for c in comps if c.get("type") != "cryptographic-asset" and not is_neutral(c)
               and lib in component_canons(c)]
    cause = None
    if not any(exact_version(c.get("version") or "", ver) for c in matches):
        if not matches:
            elsewhere = any(canon_name((s.split("@", 1)[0]).rsplit("/", 1)[-1]) == lib
                            for c in comps for s in c.get("contains") or [])
            cause = "wrong_owner" if elsewhere else "undetermined"
        elif any(not c.get("version") for c in matches):
            cause = "found_no_version"
        elif all(c.get("borrowed") for c in matches):
            cause = "version_borrowed"
        else:
            cause = "version_wrong"
    labelled = []
    for c in comps:
        if c.get("type") not in ms.PHANTOM_TYPES or c.get("confidence") is None or is_neutral(c):
            continue
        if c.get("type") == "cryptographic-asset":
            continue
        if lib in component_canons(c):
            if not c.get("version"):
                continue
            label = "right" if exact_version(c["version"], ver) else "wrong"
        else:
            label = "wrong"  # a claimed library that is not the one in the binary
        labelled.append(ms.label_record(item, c.get("name"), c.get("version"), c["confidence"], label))
    return cause, labelled


def _run_firmbom(binary: Path, out: Path) -> dict[str, Any]:
    if (out / "run.json").exists():
        return json.loads((out / "run.json").read_text(encoding="utf-8"))
    return common.run_firmbom(binary, out, [])


def _run_tool(tool: str, items: list[tuple[str, Path, Path]], commit: str) -> tuple[dict, dict, dict, dict]:
    runs = common.runs_dir(CORPUS, tool, commit)
    per_item: dict[str, dict[str, Any]] = {}
    truths: dict[str, dict[str, Any]] = {}
    runs_info: dict[str, Any] = {}
    analysis: dict[str, Any] = {}
    for item, binary, truth_path in items:
        truth = json.loads(truth_path.read_text(encoding="utf-8"))
        truths[item] = truth
        out = runs / item
        if tool == "firmbom":
            runs_info[item] = _run_firmbom(binary, out)
            comps = _firmbom_components(out)
        else:
            from bench.scorers import _c_baseline

            runs_info[item] = _c_baseline.run(tool, binary, out)
            comps = _c_baseline.components(out)
        per_item[item] = score_item(truth, comps)
        analysis[item] = _analyse(item, truth, comps) if tool == "firmbom" else (None, [])
    return aggregate(per_item, truths), per_item, runs_info, analysis


def _split_items(split: str) -> list[tuple[str, Path, Path]]:
    return [x for x in corpus.items() if common.split_of(CORPUS, x[0]) == split]


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, Any]:
    items = _split_items(split)
    if not items:
        raise RuntimeError(f"C: no items in split {split}")
    agg, per_item, runs_info, analysis = _run_tool(tool, items, commit)
    causes = [c for c, _ in analysis.values() if c is not None]
    labelled = [x for _, labs in analysis.values() for x in labs]
    detail = {"split": split, "commit": commit, "tool": tool, "items": len(items), "aggregate": agg,
              "per_item": per_item, "runs": runs_info, "miss_causes": ms.cause_table(causes),
              "labelled_components": labelled}
    if tool == "firmbom":
        metrics = {
            "C.found_recall": agg["found_recall"],
            "C.component_recall": agg["found_recall"],
            "C.exact_version": agg["exact_version"],
            "C.minor_version": agg["minor_version"],
            "C.false_components_per_100": agg["false_components_per_100"],
            "C.false_per_100_binaries": agg["false_components_per_100"],
            "C.crypto_assets_per_100": agg["crypto_assets_per_100"],
            # reported only (no threshold): unversioned copies of a library the same scan reports with a version
            "C.duplicate_components_per_100": agg["duplicate_components_per_100"],
        }
        save_result(split, commit, "C", metrics, detail)
        return metrics
    prefix = f"C.{tool}"
    metrics = {
        f"{prefix}.found_recall": agg["found_recall"],
        f"{prefix}.exact_version": agg["exact_version"],
        f"{prefix}.minor_version": agg["minor_version"],
        f"{prefix}.false_components_per_100": agg["false_components_per_100"],
    }
    save_result(split, commit, f"C-{tool}", metrics, detail)
    return metrics

