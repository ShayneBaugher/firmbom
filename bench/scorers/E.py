"""Scorer for corpus E (public vendor firmware): robustness and coverage, not identification.

Run:  python -m bench score E --split tuning                 (firmbom, default options)
      python -m bench score E --split tuning --tool unblob   (open baseline, same rootfs rule)

Per item the scorer records the exit code, scan status and reasons, whether a Linux root filesystem was reached (or,
for RTOS and raw images, whether firmbom identified the platform of a complete scan), the share of unexplained bytes,
tracebacks, wall time and peak resident memory of the process tree (polled every 100 ms with psutil, as H does), and
a specific-reason class for items that stopped short. The rules are in bench/scorers/_e_match.py.

Metrics (firmbom, saved as results/<split>/<commit>/E.json):
  E.rootfs_or_reason  share of items that reached a root filesystem or carry a specific reason   (thresholds.json)
  E.silent_incomplete share of items reported complete with unexplained bytes above 1 %          (thresholds.json)
  E.rootfs_share      share of items that reached a Linux root filesystem
  E.platform_share    share of items where firmbom identified the platform of a complete RTOS or raw image
  E.failures          items with a traceback, a crash, a non-0/4 exit, an exit/verdict mismatch or a limit breach
Limits: wall time above 3600 s or peak RSS above 8 GiB is a breach; the process tree is killed at 7200 s.

Unblob (E-unblob.json): E.unblob.rootfs_share and E.unblob.failures, on the same items.
The held-out split is never run here (bench gate is the only held-out path).
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import psutil

from ..common import REPO, pack_args, runs_dir, split_of
from ..corpora import E as corpus
from ..scorecard import results_dir, save_result
from . import _e_match as M

CORPUS = "E"
BENCH_SCORERS = Path(__file__).resolve().parent
UNBLOB_IMAGE = "ghcr.io/onekey-sec/unblob:latest"
INCOMPLETE_EXIT = 4
TIME_LIMIT_S = 3600
HARD_KILL_S = 7200
MEM_LIMIT = 8 * 1024 ** 3
POLL_S = 0.1
DEFAULT_WORKERS = 1  # firmbom scans are disk- and memory-heavy; one at a time keeps the timings comparable


def _kill_tree(proc: psutil.Process) -> None:
    """Kill only the process tree rooted at the process this scorer started."""
    try:
        victims = proc.children(recursive=True) + [proc]
    except psutil.Error:
        return
    for q in victims:
        try:
            q.kill()
        except psutil.Error:
            pass


def _tree_paths(out: Path) -> list[str]:
    tree = out / "tree.jsonl"
    paths: list[str] = []
    if tree.exists():
        with open(tree, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    p = json.loads(line).get("path")
                except ValueError:
                    continue
                if p:
                    paths.append(str(p))
    return paths


def _read_doc(out: Path) -> dict[str, Any] | None:
    p = out / "scan.json"
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"__parse_error__": True}


def _truth(truth_path: Path) -> dict[str, Any]:
    return json.loads(truth_path.read_text(encoding="utf-8"))


def _run_firmbom_item(item_id: str, image: Path, truth: dict[str, Any], run_root: Path) -> dict[str, Any]:
    item_dir = run_root / item_id
    row_path = item_dir / "row.json"
    if row_path.exists():
        return json.loads(row_path.read_text(encoding="utf-8"))
    out = item_dir / "out"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-c", "from firmbom.cli import main; raise SystemExit(main())", "scan", str(image),
           "-o", str(out), "-f", "json", "cyclonedx", "spdx", "tree"] + pack_args()[0]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO / "src") + os.pathsep + env.get("PYTHONPATH", "")
    so_path, se_path = item_dir / "stdout.txt", item_dir / "stderr.txt"
    peak_rss, killed = 0, False
    t0 = time.monotonic()
    with open(so_path, "wb") as so, open(se_path, "wb") as se:
        p = subprocess.Popen(cmd, stdout=so, stderr=se, env=env)
        try:
            proc = psutil.Process(p.pid)
        except psutil.Error:
            proc = None
        while True:
            rc = p.poll()
            if proc is not None:
                try:
                    tree = [proc] + proc.children(recursive=True)
                    rss = 0
                    for q in tree:
                        try:
                            rss += q.memory_info().rss
                        except psutil.Error:
                            pass
                    peak_rss = max(peak_rss, rss)
                except psutil.Error:
                    pass
            if rc is not None:
                break
            if time.monotonic() - t0 > HARD_KILL_S:
                killed = True
                if proc is not None:
                    _kill_tree(proc)
                p.wait()
                break
            time.sleep(POLL_S)
    wall = time.monotonic() - t0
    rc = p.returncode
    stdout_text = so_path.read_text(encoding="utf-8", errors="replace")
    stderr_text = se_path.read_text(encoding="utf-8", errors="replace")
    traceback = "Traceback (most recent call last)" in stderr_text or "Traceback (most recent call last)" in stdout_text
    doc = _read_doc(out)
    paths = _tree_paths(out)
    row = M.item_row(truth["_item"], doc if doc and "__parse_error__" not in doc else None, paths, truth["bytes"])
    failures: list[str] = []
    partial = bool(doc) and doc.get("info", {}).get("scan_status") == "partial"
    if traceback:
        failures.append("traceback")
    if killed or rc is None or rc not in (0, INCOMPLETE_EXIT):
        failures.append("nonzero_exit")
    elif doc is not None and "__parse_error__" not in doc and (rc == INCOMPLETE_EXIT) != partial:
        failures.append("exit_status_mismatch")
    if doc is None:
        failures.append("no_scan_json")
    if wall > TIME_LIMIT_S:
        failures.append("time")
    if peak_rss > MEM_LIMIT:
        failures.append("memory")
    row.update({"exit": rc, "killed": killed, "wall_s": round(wall, 1),
                "peak_rss_mb": round(peak_rss / 2 ** 20, 1), "traceback": traceback, "failures": failures,
                "stderr_tail": stderr_text[-600:] if failures else ""})
    item_dir.mkdir(parents=True, exist_ok=True)
    row_path.write_text(json.dumps(row, indent=1, sort_keys=True, default=str), encoding="utf-8")
    return row


def _run_unblob_item(item_id: str, image: Path, truth: dict[str, Any], run_root: Path) -> dict[str, Any]:
    item_dir = run_root / item_id
    row_path = item_dir / "row.json"
    if row_path.exists():
        return json.loads(row_path.read_text(encoding="utf-8"))
    out = item_dir / "out"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True, exist_ok=True)
    cmd = ["docker", "run", "--rm", "--entrypoint", "python3",
           "-v", f"{image.parent.as_posix()}:/in:ro", "-v", f"{out.as_posix()}:/out",
           "-v", f"{BENCH_SCORERS.as_posix()}:/src:ro", UNBLOB_IMAGE, "/src/_e_unblob.py", f"/in/{image.name}", "/out"]
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=4 * 3600)
    wall = time.time() - t0
    run_json = out / "run.json"
    run = json.loads(run_json.read_text(encoding="utf-8")) if run_json.exists() else {}
    paths = _tree_paths(out)
    row = M.item_row(truth["_item"], None, paths, truth["bytes"])
    failures = []
    if p.returncode != 0 or run.get("exit") not in (0, None):
        failures.append("nonzero_exit")
    row.update({"exit": p.returncode, "unblob_exit": run.get("exit"), "wall_s": round(wall, 1),
                "failures": failures, "stderr_tail": (p.stderr or "")[-600:] if failures else ""})
    item_dir.mkdir(parents=True, exist_ok=True)
    row_path.write_text(json.dumps(row, indent=1, sort_keys=True, default=str), encoding="utf-8")
    return row


def _items(split: str) -> list[tuple[str, Path, dict[str, Any]]]:
    out = []
    for item, image, truth_path in corpus.items():
        if split_of(CORPUS, item) != split:
            continue
        t = _truth(truth_path)
        t["_item"] = {"id": item, "vendor": t["vendor"], "format": image.name.split(".", 1)[1] if "." in image.name else "",
                      "bytes": t["bytes"]}
        out.append((item, image, t))
    return out


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, float]:
    if tool not in ("firmbom", "unblob"):
        raise SystemExit("corpus E scores firmbom (default) or the unblob baseline")
    selected = _items(split)
    if not selected:
        raise RuntimeError(f"E: no items in split {split}")
    run_root = runs_dir(CORPUS, tool, commit)
    runner = _run_firmbom_item if tool == "firmbom" else _run_unblob_item
    workers = int(os.environ.get("E_WORKERS", DEFAULT_WORKERS))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(runner, item, image, t, run_root) for item, image, t in selected]
        rows = [f.result() for f in futs]
    rows.sort(key=lambda r: r["id"])
    n = len(rows)
    fails = [r for r in rows if r["failures"]]
    metrics: dict[str, float] = {}
    if tool == "firmbom":
        metrics.update(M.aggregate(rows))
        metrics["E.failures"] = float(len(fails))
        metrics["E.items_run"] = float(n)
        metrics["E.tracebacks"] = float(sum(r["traceback"] for r in rows))
        metrics["E.time_breaches"] = float(sum("time" in r["failures"] for r in rows))
        metrics["E.memory_breaches"] = float(sum("memory" in r["failures"] for r in rows))
        metrics["E.unexplained_over_1pct_items"] = float(sum(r["silent_incomplete"] for r in rows))
    else:
        metrics = {"E.unblob.rootfs_share": round(sum(r["rootfs"] for r in rows) / n, 6) if n else 0.0,
                   "E.unblob.failures": float(len(fails)), "E.unblob.items_run": float(n)}
    detail = {"split": split, "commit": commit, "tool": tool, "items": n,
              "per_vendor": M.per_group(rows, "vendor"), "per_format": M.per_group(rows, "format"),
              "rows": rows, "reasons_seen": sorted({x for r in rows for x in r.get("reasons", [])})[:400]}
    d = results_dir(split, commit)
    d.mkdir(parents=True, exist_ok=True)
    name = "E" if tool == "firmbom" else "E-unblob"
    with open(d / f"{name}_items.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "vendor", "format", "exit", "wall_s", "peak_rss_mb", "rootfs", "reached", "scan_status",
                    "specific_reason", "unexplained_share", "silent_incomplete", "traceback", "failures"])
        for r in rows:
            w.writerow([r["id"], r["vendor"], r["format"], r.get("exit"), r.get("wall_s"), r.get("peak_rss_mb"),
                        r["rootfs"], r.get("reached"), r.get("scan_status"), r.get("specific_reason"),
                        r.get("unexplained_share"), r.get("silent_incomplete"), r.get("traceback"),
                        ";".join(r.get("failures", []))])
    save_result(split, commit, name, metrics, detail)
    return metrics
