"""Scorer for corpus D (RTOS and microcontroller builds). Does not import firmbom.

``score(split, commit, tool="firmbom")``: runs firmbom (``common.run_firmbom``, with ``-w`` only, default options) on
each item's headline image (the .bin or merged flash image, the variant that stripped firmware ships) and on its
ELF (a second view, in the detail only). Components come from ``scan.json``. The matching rules are in
``_d_match.py``; the manifest is the item's ``truth.json`` (built by ``corpora/D.py`` from ``west spdx`` and
``esp-idf-sbom``).

Metrics (pooled over the split's items, headline image):
  D.module_recall  = manifest modules found by name / manifest modules
  D.wrong_rate     = wrong reported components / reported components that are not toolchain runtime

A wrong component is a reported module whose version contradicts the manifest, or a reported module that the
manifest does not list (toolchain runtime such as newlib, picolibc and libgcc is neutral in both).
The detail keeps the per-family and per-target breakdowns, the ELF view, per-item counts and the wrong examples.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .. import common
from ..corpora import D as corpus_d
from ..scorecard import save_result
from . import _d_match as m
from . import _measure as ms

CORPUS = "D"
TOOL = "firmbom"


def _run(item: str, image: Path, commit: str, view: str) -> Path:
    out = common.runs_dir(CORPUS, TOOL, commit) / f"{item}--{view}"
    if not (out / "scan.json").exists():
        common.run_firmbom(image, out, ["-w", str(common.data_root() / "tmp" / f"D-work-{commit}-{item}-{view}")])
    return out


def _components(run: Path) -> list[dict[str, Any]]:
    if not (run / "scan.json").exists():
        return []
    scan = json.loads((run / "scan.json").read_text(encoding="utf-8"))
    return [{"name": c.get("name") or "", "version": c.get("version") or "", "type": c.get("type") or "",
             "confidence": c.get("confidence"), "contains": list(c.get("contains") or [])}
            for c in (scan.get("components") or [])]


def _analyse(item: str, truth: dict[str, Any], comps: list[dict[str, Any]], res: dict[str, Any]
             ) -> tuple[list[str], list[dict[str, Any]]]:
    """M2 causes of the modules not found (one cause each), and M4 labels of the reported components."""
    causes = []
    for p in res["per_module"]:
        if p["found"]:
            continue
        key = p["key"]
        elsewhere = any(m.canonical(s.rsplit("/", 1)[-1].split("@", 1)[0]) == key
                        for c in comps for s in c["contains"])
        causes.append("wrong_owner" if elsewhere else "undetermined")
    truth_keys: dict[str, list[str]] = {}  # every version the manifest gives a key (see match_components)
    for mod in truth["modules"]:
        truth_keys.setdefault(m.canonical(mod["name"]), []).append(mod.get("version") or "")
    rank = {"match": 0, "unknown": 1, "contradict": 2}
    labelled = []
    for c in _usable(truth, comps):
        if c["type"] not in ms.PHANTOM_TYPES or c["confidence"] is None or not c["version"]:
            continue
        if (c["type"] == "cryptographic-asset"):
            continue
        key = m.canonical(c["name"])
        if key not in truth_keys:
            label = "wrong"
        else:
            verdict = min((m.version_verdict(c["version"], tv) for tv in truth_keys[key]), key=rank.__getitem__)
            if verdict == "unknown":
                continue
            label = "right" if verdict == "match" else "wrong"
        labelled.append(ms.label_record(item, c["name"], c["version"], c["confidence"], label))
    return causes, labelled


def _usable(truth: dict[str, Any], comps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop components that name the sample application itself (the app is not a manifest module: neutral)."""
    neutral = {m.norm(x) for x in truth.get("neutral", [])}
    return [c for c in comps if m.norm(c["name"]) not in neutral]


def _sum(parts: list[dict[str, Any]]) -> dict[str, Any]:
    found = sum(p["found"] for p in parts)
    total = sum(p["total"] for p in parts)
    wrong = sum(p["wrong"] for p in parts)
    answered = sum(p["answered"] for p in parts)
    return {"found": found, "total": total, "wrong": wrong, "answered": answered,
            "module_recall": round(found / total, 4) if total else None,
            "wrong_rate": round(wrong / answered, 4) if answered else None}


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, Any]:
    if tool != TOOL:
        raise ValueError("D scorer: only firmbom is run by this scorer; baselines are recorded in the detail")
    items = [(i, img, tp) for i, img, tp in corpus_d.items() if common.split_of(CORPUS, i) == split]
    if not items:
        raise RuntimeError(f"D: no built items in split {split}")
    per_item: dict[str, Any] = {}
    head_parts: list[dict[str, Any]] = []
    all_causes: list[str] = []
    all_labels: list[dict[str, Any]] = []
    elf_parts: list[dict[str, Any]] = []
    by_family: dict[str, list[dict[str, Any]]] = {}
    by_target: dict[str, list[dict[str, Any]]] = {}
    for item, img, tp in items:
        truth = json.loads(tp.read_text(encoding="utf-8"))
        run = _run(item, img, commit, "headline")
        head_comps = _components(run)
        res = m.match_components(truth["modules"], _usable(truth, head_comps))
        item_causes, item_labels = _analyse(item, truth, head_comps, res)
        all_causes += item_causes
        all_labels += item_labels
        head_parts.append(res)
        by_family.setdefault(truth["family"], []).append(res)
        by_target.setdefault(truth.get("target") or truth.get("board") or "?", []).append(res)
        elf_rec: dict[str, Any] = {}
        if truth.get("elf"):
            elf_run = _run(item, Path(tp.parent / truth["elf"]), commit, "elf")
            elf_res = m.match_components(truth["modules"], _usable(truth, _components(elf_run)))
            elf_parts.append(elf_res)
            elf_rec = {"found": elf_res["found"], "total": elf_res["total"], "wrong": elf_res["wrong"],
                       "answered": elf_res["answered"], "wrong_examples": elf_res["wrong_examples"][:10]}
        per_item[item] = {"family": truth["family"], "headline": truth["headline"],
                          "found": res["found"], "total": res["total"], "wrong": res["wrong"],
                          "answered": res["answered"], "missing": [p["key"] for p in res["per_module"]
                                                                 if not p["found"]][:20],
                          "wrong_examples": res["wrong_examples"][:10], "elf_view": elf_rec,
                          "scan_components": len(_components(run))}
    overall = _sum(head_parts)
    metrics: dict[str, float] = {}
    if overall["module_recall"] is not None:
        metrics["D.module_recall"] = overall["module_recall"]
    if overall["wrong_rate"] is not None:
        metrics["D.wrong_rate"] = overall["wrong_rate"]
    detail = {
        "split": split, "commit": commit, "tool": TOOL, "items": sorted(i for i, _, _ in items),
        "firmbom_args": "-w only (default options)",
        "headline": overall,
        "elf_view": _sum(elf_parts) if elf_parts else None,
        "by_family": {k: _sum(v) for k, v in by_family.items()},
        "by_target": {k: _sum(v) for k, v in by_target.items()},
        "per_item": per_item,
        "alias_table": m.ALIASES,
        "toolchain_neutral": sorted(m.NEUTRAL_RUNTIME),
        "miss_causes": ms.cause_table(all_causes),
        "miss_definition": "a manifest module not found by canonical name in the headline image's components",
        "labelled_components": all_labels,
    }
    save_result(split, commit, "D", metrics, detail)
    return metrics
