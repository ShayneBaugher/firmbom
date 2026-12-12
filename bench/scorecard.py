"""Compute the 1-5 scorecard from metric results.

Results are JSON files under ``<data_root>/results/<split>/<commit>/*.json``, each ``{"metrics": {id: value}}``
written by a scorer. ``python -m bench.scorecard --commit X --split heldout`` prints the table and writes
``scorecard.json`` next to the results.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .common import BENCH_SRC, data_root

THRESHOLDS = BENCH_SRC / "thresholds.json"


def level(metric: dict[str, Any], value: float | None) -> int:
    if value is None:
        return 1
    up = metric["dir"] == "up"
    lv = 2
    for n in (3, 4, 5):
        t = metric[f"l{n}"]
        if (value >= t) if up else (value <= t):
            lv = n
        else:
            break
    return lv


def compute(metrics: dict[str, float]) -> dict[str, Any]:
    th = json.loads(THRESHOLDS.read_text(encoding="utf-8"))
    areas = {}
    for area, ms in th.items():
        if area.startswith("_"):
            continue
        rows = []
        for m in ms:
            v = metrics.get(m["id"])
            rows.append({"id": m["id"], "value": v, "level": level(m, v),
                         "needs_for_5": m["l5"], "dir": m["dir"]})
        areas[area] = {"score": min(r["level"] for r in rows), "metrics": rows}
    return areas


def results_dir(split: str, commit: str) -> Path:
    return data_root() / "results" / split / commit


def load_metrics(split: str, commit: str) -> dict[str, float]:
    out: dict[str, float] = {}
    d = results_dir(split, commit)
    for p in sorted(d.glob("*.json")) if d.exists() else []:
        if p.name == "scorecard.json":
            continue
        doc = json.loads(p.read_text(encoding="utf-8"))
        out.update(doc.get("metrics", {}))
    return out


def save_result(split: str, commit: str, name: str, metrics: dict[str, float], detail: Any = None) -> Path:
    d = results_dir(split, commit)
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{name}.json"
    p.write_text(json.dumps({"metrics": metrics, "detail": detail}, indent=1, sort_keys=True, default=str),
                 encoding="utf-8")
    return p


def compare(split: str, base: str, other: str, prefixes: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """Every metric of two result labels side by side (rule 4 of bench/README.md: a knowledge-base run beside the
    run without it), with the gated direction where the scorecard gates the metric."""
    a, b = load_metrics(split, base), load_metrics(split, other)
    th = json.loads(THRESHOLDS.read_text(encoding="utf-8"))
    dirs = {m["id"]: m["dir"] for area, ms in th.items() if not area.startswith("_") for m in ms}
    rows = []
    for mid in sorted(set(a) | set(b)):
        if prefixes and not mid.startswith(prefixes):
            continue
        va, vb = a.get(mid), b.get(mid)
        delta = vb - va if isinstance(va, (int, float)) and isinstance(vb, (int, float)) else None
        better = None
        if delta is not None and mid in dirs and delta:
            better = (delta > 0) == (dirs[mid] == "up")
        rows.append({"id": mid, base: va, other: vb, "delta": delta, "gated": mid in dirs, "better": better})
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.scorecard")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--split", default="tuning", choices=["tuning", "heldout"])
    a = ap.parse_args(argv)
    areas = compute(load_metrics(a.split, a.commit))
    for area, r in areas.items():
        weak = [f"{m['id']}={m['value']}" for m in r["metrics"] if m["level"] == r["score"]]
        print(f"{area:16} {r['score']}   limited by: {', '.join(weak)[:150]}")
    d = results_dir(a.split, a.commit)
    d.mkdir(parents=True, exist_ok=True)
    (d / "scorecard.json").write_text(json.dumps(areas, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
