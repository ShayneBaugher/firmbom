"""M4: calibration of reported confidence against correctness, pooled over the tuning runs of corpora A to D.

``python -m bench.calibrate --commit X [--split tuning]``

Reads the labelled components each scorer saves in its result detail (``labelled_components``: a reported
library or application with a confidence, labelled right or wrong against the item's truth; unversioned claims and
components whose files the truth does not explain are not labelled) and writes ``calibration.json`` next to the
scorer results in ``results/<split>/<commit>/``.

Bands are 10 points wide. For each band the share of right components is compared with the band's mean reported
confidence c: the band passes when the share is at least c - 0.05 (at least c are right, within 5 points).
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from . import scorecard
from .scorers import _measure as ms

CORPORA = ("A", "B", "C", "D")
TOLERANCE = 0.05


def _rows(split: str, commit: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    pooled: list[dict[str, Any]] = []
    sources: dict[str, Any] = {}
    for corpus in CORPORA:
        path = scorecard.results_dir(split, commit) / f"{corpus}.json"
        if not path.exists():
            sources[corpus] = {"result": "missing"}
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        labelled = (doc.get("detail") or {}).get("labelled_components")
        if labelled is None:
            sources[corpus] = {"result": "no labelled_components in the result; rescore the corpus"}
            continue
        sources[corpus] = {"labelled": len(labelled),
                           "right": sum(1 for x in labelled if x["label"] == "right")}
        pooled += [dict(x, corpus=corpus) for x in labelled]
    return pooled, sources


def build(split: str, commit: str) -> dict[str, Any]:
    pooled, sources = _rows(split, commit)
    bands = []
    for b in range(10):
        rows = [x for x in pooled if ms.band_of(float(x["confidence"])) == b]
        n = len(rows)
        right = sum(1 for x in rows if x["label"] == "right")
        mean_conf = sum(float(x["confidence"]) for x in rows) / n if n else None
        share = right / n if n else None
        bands.append({
            "band": f"{b * 10}-{b * 10 + 10}%",
            "components": n,
            "right": right,
            "share_right": round(share, 4) if share is not None else None,
            "mean_reported_confidence": round(mean_conf, 4) if mean_conf is not None else None,
            "passes": (share >= mean_conf - TOLERANCE) if n else None,
            "by_corpus": {c: sum(1 for x in rows if x["corpus"] == c) for c in CORPORA},
        })
    n_all = len(pooled)
    right_all = sum(1 for x in pooled if x["label"] == "right")
    out = {
        "split": split, "commit": commit, "corpora": list(CORPORA), "sources": sources,
        "labelled_components": n_all, "right_share": round(right_all / n_all, 4) if n_all else None,
        "bands": bands,
        "rule": "band passes when share_right >= mean reported confidence - 0.05",
        "labels": "right: name and upstream version match a truth package owning the component's files "
                  "(A, B: package identity; C: library and exact version; D: module and version); wrong: "
                  "contradicting name or version, or a component the truth does not contain",
        "not_labelled": "unversioned claims, components whose files no truth package explains, and components "
                        "with no confidence",
    }
    scorecard.save_result(split, commit, "calibration", {}, out)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.calibrate")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--split", default="tuning", choices=["tuning", "heldout"])
    a = ap.parse_args(argv)
    out = build(a.split, a.commit)
    print(f"pooled {out['labelled_components']} labelled components (right share {out['right_share']})")
    for b in out["bands"]:
        print(f"{b['band']:>8} n={b['components']:5d} share_right={b['share_right']} "
              f"mean_conf={b['mean_reported_confidence']} passes={b['passes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
