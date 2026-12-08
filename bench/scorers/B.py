"""Scorer for corpus B (OpenWrt and Buildroot build-system truth). Does not import firmbom.

For each item of the split, every truth package that owns at least one ELF file is classified by the firmbom
components that own those files (``tree.jsonl``: a file row's ``component`` names a ``bom_ref`` of ``scan.json``).
The outcome rules are in ``bench/scorers/_b_match.py``:

  ok, unversioned, wrong_version, misnamed, missing

Metrics (per split, OpenWrt and Buildroot combined):
  B.name_version_recall  = ok / truth packages with an ELF file
  B.wrong_rate           = (wrong_version + misnamed) / (ok + unversioned + wrong_version + misnamed)
                           (the share of the packages firmbom attributed to a component that are wrong)

The detail keeps, besides the metrics:
  by_kind      the same counts for ``openwrt-rootfs`` and ``buildroot-rootfs``
  by_category  the same counts for kernel modules (``kmod-*``) and userland packages
  per_item     counts, run status and the wrong examples of each item
  alt_cpe      the same counts when the truth name also includes the feed's CPE product. Not a metric: the
               OpenWrt feeds carry no source path, so the CPE product is the only other name the feed gives.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .. import common
from ..corpora import B as corpus_b
from ..scorecard import save_result
from . import _b_match as m

CORPUS = "B"
VULNDB = Path(r"D:\firmbom-work\tmp\vulndb-all.sqlite")
OUTCOMES = (m.OK, m.UNVERSIONED, m.WRONG_VERSION, m.MISNAMED, m.MISSING)


def _run_args(item: str, commit: str) -> list[str]:
    work = common.data_root() / "tmp" / f"work-{commit}-{item}"
    return ["--vulndb", str(VULNDB), "-w", str(work)]


def _ensure_run(item: str, image: Path, commit: str, tool: str) -> Path:
    out = common.runs_dir(CORPUS, tool, commit) / item
    if not (out / "scan.json").exists():
        if tool != "firmbom":
            raise ValueError(f"unknown tool {tool}")
        common.run_firmbom(image, out, _run_args(item, commit))
    return out


def _load_components(scan: dict[str, Any]) -> dict[str, tuple[str, str]]:
    """bom_ref -> (name, version)."""
    out: dict[str, tuple[str, str]] = {}
    for c in scan.get("components", []) or []:
        ref = c.get("bom_ref")
        if ref:
            out[ref] = (c.get("name") or "", c.get("version") or "")
    return out


def _file_owners(run: Path, comps: dict[str, tuple[str, str]], wanted: set[str]) -> dict[str, list[tuple[str, str]]]:
    """For each wanted rootfs path (e.g. /bin/busybox), the owning components (name, version) from tree.jsonl."""
    owners: dict[str, list[tuple[str, str]]] = {}
    tree = run / "tree.jsonl"
    if not tree.exists():
        return owners
    with open(tree, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            rel = row.get("rel")
            if row.get("kind") != "file" or rel not in wanted:
                continue
            ref = row.get("component")
            if not ref:
                continue
            owners.setdefault(rel, []).append(comps.get(ref, (ref, "")))
    return owners


def _category(name: str) -> str:
    return "kernel_module" if name.startswith("kmod-") else "userland"


def _classify_all(packages: list[dict[str, Any]], owners: dict[str, list[tuple[str, str]]],
                  alt: bool) -> list[dict[str, Any]]:
    out = []
    for p in packages:
        names = [p["name"]] + ([p["source_basename"]] if p.get("source_basename") else [])
        if alt and p.get("cpe_product"):
            names.append(p["cpe_product"])
        pair: list[tuple[str, str]] = []
        for e in p["elf_files"]:
            pair.extend(owners.get(e, []))
        out.append({"name": p["name"], "version": p.get("version", ""), "category": _category(p["name"]),
                    "outcome": m.classify(names, p.get("version", ""), pair),
                    "elf_files": p["elf_files"][:5],
                    "owners": sorted({f"{n}@{v}" for n, v in pair})[:6]})
    return out


def _score_item(truth: dict[str, Any], run: Path) -> dict[str, Any]:
    run_rec: dict[str, Any] = {}
    if (run / "run.json").exists():
        run_rec = json.loads((run / "run.json").read_text(encoding="utf-8"))
    res: dict[str, Any] = {"kind": truth.get("kind", ""), "run_exit": run_rec.get("exit"), "packages": [],
                           "alt_packages": []}
    elf_pkgs = [p for p in truth["packages"] if p.get("elf_files")]
    if not (run / "scan.json").exists():
        res["error"] = f"no scan.json (exit {run_rec.get('exit')})"
        res["packages"] = [{"name": p["name"], "version": p.get("version", ""), "category": _category(p["name"]),
                            "outcome": m.MISSING, "elf_files": p["elf_files"][:5], "owners": []}
                           for p in elf_pkgs]
        res["alt_packages"] = res["packages"]
        return res
    scan = json.loads((run / "scan.json").read_text(encoding="utf-8"))
    comps = _load_components(scan)
    wanted = {e for p in elf_pkgs for e in p["elf_files"]}
    owners = _file_owners(run, comps, wanted)
    res["packages"] = _classify_all(elf_pkgs, owners, alt=False)
    res["alt_packages"] = _classify_all(elf_pkgs, owners, alt=True)
    return res


def _counts(records: list[dict[str, Any]]) -> dict[str, int]:
    c = {k: 0 for k in OUTCOMES}
    for r in records:
        c[r["outcome"]] += 1
    return c


def _rates(counts: dict[str, int]) -> dict[str, Any]:
    total = sum(counts.values())
    ok = counts[m.OK]
    answered = ok + counts[m.UNVERSIONED] + counts[m.WRONG_VERSION] + counts[m.MISNAMED]
    wrong = counts[m.WRONG_VERSION] + counts[m.MISNAMED]
    return {"total": total, "counts": counts,
            "name_version_recall": round(ok / total, 4) if total else None,
            "wrong_rate": round(wrong / answered, 4) if answered else None}


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, float]:
    items = [(i, img, tp) for i, img, tp in corpus_b.items() if common.split_of(CORPUS, i) == split]
    per_item: dict[str, Any] = {}
    all_main: list[dict[str, Any]] = []
    all_alt: list[dict[str, Any]] = []
    by_kind: dict[str, list[dict[str, Any]]] = {}
    by_cat: dict[str, list[dict[str, Any]]] = {}
    alt_by_kind: dict[str, list[dict[str, Any]]] = {}
    for item, img, tp in items:
        truth = json.loads(tp.read_text(encoding="utf-8"))
        run = _ensure_run(item, img, commit, tool)
        res = _score_item(truth, run)
        kind = res["kind"] or "unknown"
        all_main += res["packages"]
        all_alt += res["alt_packages"]
        by_kind.setdefault(kind, []).extend(res["packages"])
        alt_by_kind.setdefault(kind, []).extend(res["alt_packages"])
        for r in res["packages"]:
            by_cat.setdefault(r["category"], []).append(r)
        per_item[item] = {"kind": kind, "run_exit": res["run_exit"], "error": res.get("error", ""),
                          "counts": _counts(res["packages"]),
                          "wrong_examples": [r for r in res["packages"]
                                             if r["outcome"] in (m.WRONG_VERSION, m.MISNAMED)][:25]}
    overall = _rates(_counts(all_main))
    metrics: dict[str, float] = {}
    if overall["name_version_recall"] is not None:
        metrics["B.name_version_recall"] = overall["name_version_recall"]
    if overall["wrong_rate"] is not None:
        metrics["B.wrong_rate"] = overall["wrong_rate"]
    detail = {
        "split": split, "commit": commit, "tool": tool, "items": sorted(i for i, _, _ in items),
        "combined": overall,
        "by_kind": {k: _rates(_counts(v)) for k, v in by_kind.items()},
        "by_category": {k: _rates(_counts(v)) for k, v in by_cat.items()},
        "alt_cpe": {"combined": _rates(_counts(all_alt)),
                    "by_kind": {k: _rates(_counts(v)) for k, v in alt_by_kind.items()}},
        "per_item": per_item,
        "rules": {"ok": "owner name matches and same upstream version",
                  "unversioned": "owner name matches, firmbom gives no version",
                  "wrong_version": "owner name matches, different upstream version",
                  "misnamed": "owners exist, none name-matches",
                  "missing": "no owner for any ELF file",
                  "name": "package name (lower case, _ and . as -, lib prefix optional); OpenWrt source basename "
                          "when the truth has one (none: the published feeds carry no Source field)"},
    }
    save_result(split, commit, "B", metrics, detail)
    return metrics
