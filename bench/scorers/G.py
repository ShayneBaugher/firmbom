"""Corpus G scorer: does the tool extract every file of the image with identical content?

``score(split, commit, tool)``: runs the tool on the split's items when no run exists yet, maps its extraction to
the truth of each item (bench/scorers/_g_match.py), and saves:

- for firmbom: ``G.file_completeness``, ``G.content_identical`` (means over formats), ``G.margin_vs_best_open``
  (firmbom content_identical minus the best baseline) and the per-format table in the detail; baselines are run
  and saved as ``G-<baseline>.json`` with metrics named ``G.<baseline>.*``;
- for a baseline tool: the same metrics named ``G.<tool>.*`` in ``G-<tool>.json``.

firmbom's content identity is its own recorded SHA-256 per file in ``tree.jsonl`` (the file the brief names), compared
with the truth hash. Baseline content identity is hashed inside the baseline's container (_g_baseline.py).
This module does not import firmbom.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from bench import common
from bench.corpora import G as corpus
from bench.scorecard import save_result
from bench.scorers._g_match import aggregate, score_item

CORPUS = "G"
BASELINES = {
    "unblob": {"image": "ghcr.io/onekey-sec/unblob:latest", "entrypoint": "python3"},
}
VULNDB = Path(r"D:\firmbom-work\tmp\vulndb-all.sqlite")
BENCH = Path(__file__).resolve().parent


def _firmbom_rows(out: Path) -> list[dict[str, Any]]:
    tree = out / "tree.jsonl"
    if not tree.exists():
        return []
    rows = []
    for line in tree.read_text(encoding="utf-8").splitlines():
        d = json.loads(line)
        rows.append({"path": d["path"], "kind": d.get("kind"), "sha256": d.get("sha256"),
                     "size": d.get("size"), "link_target": d.get("link_target")})
    return rows


def _baseline_rows(out: Path) -> list[dict[str, Any]]:
    rows_file = out / "rows.jsonl"
    if not rows_file.exists():
        return []
    return [json.loads(x) for x in rows_file.read_text(encoding="utf-8").splitlines() if x.strip()]


def _run_firmbom(image: Path, out: Path) -> dict[str, Any]:
    if (out / "run.json").exists():
        return json.loads((out / "run.json").read_text(encoding="utf-8"))
    work = common.data_root() / "tmp" / "G-firmbom-work" / out.name
    shutil.rmtree(work, ignore_errors=True)
    rec = common.run_firmbom(image, out, ["tree", "-w", str(work), "--vulndb", str(VULNDB)])
    shutil.rmtree(work, ignore_errors=True)
    return rec


def _run_baseline(tool: str, image: Path, out: Path) -> dict[str, Any]:
    import subprocess
    import time

    if (out / "rows.jsonl").exists():
        return json.loads((out / "baseline_run.json").read_text(encoding="utf-8"))
    out.mkdir(parents=True, exist_ok=True)
    spec = BASELINES[tool]
    cmd = ["docker", "run", "--rm", "--entrypoint", spec["entrypoint"],
           "-v", f"{image.parent.as_posix()}:/in:ro",
           "-v", f"{out.as_posix()}:/out",
           "-v", f"{BENCH.as_posix()}:/src:ro",
           spec["image"], "/src/_g_baseline.py", tool, f"/in/{image.name}", f"/tmp/work-{tool}", "/out/rows.jsonl"]
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=4 * 3600)
    rec = {"exit": p.returncode, "seconds": round(time.time() - t0, 1), "stderr_tail": p.stderr[-2000:],
           "stdout_tail": p.stdout[-2000:]}
    # always the latest attempt: a failed run (no rows.jsonl) is retried, and its record must not stay stale
    (out / "baseline_run.json").write_text(json.dumps(rec, indent=1), encoding="utf-8")
    return rec


def _baseline_key(tool: str) -> str:
    """A baseline's runs depend on its container image and the hashing script, not on the firmbom commit: key them
    by the image id and the script's hash so every scorecard reuses them until either changes."""
    import hashlib
    import subprocess

    spec = BASELINES[tool]
    p = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", spec["image"]],
                       capture_output=True, text=True, timeout=120)
    image_id = p.stdout.strip().split(":")[-1][:12] if p.returncode == 0 and p.stdout.strip() else "unknown"
    script = hashlib.sha256((BENCH / "_g_baseline.py").read_bytes()).hexdigest()[:12]
    return f"img-{image_id}-script-{script}"


def _run_tool(tool: str, items: list[tuple[str, Path, Path]], commit: str) -> tuple[dict, dict, dict]:
    runs = common.runs_dir(CORPUS, tool, commit if tool == "firmbom" else _baseline_key(tool))
    per_item: dict[str, dict[str, Any]] = {}
    formats: dict[str, str] = {}
    runs_info: dict[str, Any] = {}
    for item, image, truth_path in items:
        truth = json.loads(truth_path.read_text(encoding="utf-8"))
        out = runs / item
        if tool == "firmbom":
            runs_info[item] = _run_firmbom(image, out)
            rows = _firmbom_rows(out)
        else:
            runs_info[item] = _run_baseline(tool, image, out)
            rows = _baseline_rows(out)
        per_item[item] = score_item(truth, rows)
        formats[item] = truth["format"]
    return aggregate(per_item, formats), per_item, runs_info


def _split_items(split: str) -> list[tuple[str, Path, Path]]:
    return [x for x in corpus.items() if common.split_of(CORPUS, x[0]) == split]


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, Any]:
    from bench.scorecard import save_result as _save

    items = _split_items(split)
    if not items:
        raise RuntimeError(f"G: no items in split {split}")
    agg, per_item, runs_info = _run_tool(tool, items, commit)
    if tool == "firmbom":
        prefix = "G"
    else:
        prefix = f"G.{tool}"
    metrics: dict[str, Any] = {f"{prefix}.file_completeness": agg["file_completeness"],
                               f"{prefix}.content_identical": agg["content_identical"]}
    detail: dict[str, Any] = {"split": split, "commit": commit, "tool": tool, "items": len(items),
                              "per_format": agg["per_format"], "per_item": per_item, "runs": runs_info}
    if tool == "firmbom":
        baseline_ci: dict[str, float | None] = {}
        for b in BASELINES:
            b_items = _split_items(split)
            b_agg, b_per, b_runs = _run_tool(b, b_items, commit)
            baseline_ci[b] = b_agg["content_identical"]
            _save(split, commit, f"G-{b}", {
                f"G.{b}.file_completeness": b_agg["file_completeness"],
                f"G.{b}.content_identical": b_agg["content_identical"],
            }, {"per_format": b_agg["per_format"], "per_item": b_per, "runs": b_runs})
        vals = [v for v in baseline_ci.values() if v is not None]
        if vals and agg["content_identical"] is not None:
            metrics["G.margin_vs_best_open"] = round(agg["content_identical"] - max(vals), 6)
        detail["baseline_content_identical"] = baseline_ci
        save_result(split, commit, "G", metrics, detail)
    else:
        save_result(split, commit, f"G-{tool}", metrics, detail)
    return metrics
