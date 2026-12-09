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
from bench.scorers._c_match import aggregate, score_item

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
                      "cpe": c.get("cpe"), "type": c.get("type")})
    return comps


def _run_firmbom(binary: Path, out: Path) -> dict[str, Any]:
    if (out / "run.json").exists():
        return json.loads((out / "run.json").read_text(encoding="utf-8"))
    return common.run_firmbom(binary, out, [])


def _run_tool(tool: str, items: list[tuple[str, Path, Path]], commit: str) -> tuple[dict, dict, dict]:
    runs = common.runs_dir(CORPUS, tool, commit)
    per_item: dict[str, dict[str, Any]] = {}
    truths: dict[str, dict[str, Any]] = {}
    runs_info: dict[str, Any] = {}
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
    return aggregate(per_item, truths), per_item, runs_info


def _split_items(split: str) -> list[tuple[str, Path, Path]]:
    return [x for x in corpus.items() if common.split_of(CORPUS, x[0]) == split]


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, Any]:
    items = _split_items(split)
    if not items:
        raise RuntimeError(f"C: no items in split {split}")
    agg, per_item, runs_info = _run_tool(tool, items, commit)
    detail = {"split": split, "commit": commit, "tool": tool, "items": len(items), "aggregate": agg,
              "per_item": per_item, "runs": runs_info}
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

