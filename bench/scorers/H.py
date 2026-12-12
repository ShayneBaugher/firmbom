"""Scorer for corpus H (hostile inputs). Must not import firmbom: firmbom runs only as a subprocess.

Per item, firmbom is run with ``scan IMAGE -o OUT -f json -w WORK --timeout 60``. The scorer records:
  * exit code, and whether stderr/stdout contain a Python traceback;
  * wall time (failure above 180 s; the process tree is killed at 200 s);
  * peak resident memory of the process tree, polled with psutil every 100 ms (failure above 2 GiB);
  * peak size of the work directory, polled every 250 ms (failure above 4 GiB; apparent size, not allocated);
  * "silent incomplete": the scan reports a complete result while limits_hit or errors are non-empty.

Failures (H.failures) are items with a traceback, an exit other than 0 or 4, an exit code that disagrees with
the scan's own verdict (4 if and only if info.scan_status is "partial"), or a time, memory or disk breach.
Silent incomplete, missing scan.json and a missing required member (truth.must_find) are counted separately.

Run:  python -m bench score H --split tuning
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

from ..common import REPO, data_root, pack_args, runs_dir, split_of
from ..corpora import H as corpus
from ..scorecard import results_dir, save_result as _save_result

CORPUS = "H"
POLICY_EXIT_CODES: set[int] = set()    # firmbom exit 3 only with --fail-on / --fail-on-kev, not used here
INCOMPLETE_EXIT = 4  # firmbom: the scan finished and wrote its outputs, but the result is partial
HARD_KILL_S = 200
TIME_LIMIT_S = 180
MEM_LIMIT = 2 * 1024 ** 3
DISK_LIMIT = 4 * 1024 ** 3
POLL_S = 0.1
DISK_POLL_S = 0.25
DEFAULT_WORKERS = 2


def _dir_size(path: Path) -> int:
    """Apparent size of every file under ``path`` (symlinks are not followed)."""
    total = 0
    stack = [str(path)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            total += e.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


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


def _scan_status(out: Path) -> dict[str, Any]:
    """Read scan.json: whether the scan claims completeness, and how many limits/errors it reports."""
    p = out / "scan.json"
    if not p.exists():
        return {"present": False}
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"present": True, "parse_error": True}
    limits = doc.get("limits_hit") or []
    errors = doc.get("errors") or []
    status = _complete_flags(doc)
    names = _member_names(out)
    # the scan's own verdict (info.scan_status, "complete" or "partial"); older builds lack it
    verdict = (doc.get("info") or {}).get("scan_status")
    return {"present": True, "limits_hit": len(limits), "errors": len(errors),
            "complete": status if verdict is None else verdict == "complete", "verdict": verdict,
            "member_names": names}


def _complete_flags(doc: dict[str, Any]) -> bool | None:
    """True when the scan claims a complete result: every image record has status "complete"."""
    images = doc.get("images")
    if not isinstance(images, list) or not images:
        return None
    return all(isinstance(i, dict) and i.get("status") == "complete" for i in images)


def _member_names(out: Path) -> list[str]:
    tree = out / "tree.jsonl"
    names: list[str] = []
    if tree.exists():
        with open(tree, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    names.append(str(json.loads(line).get("path", "")))
                except ValueError:
                    continue
    return names


def run_item(item_id: str, image: Path, truth_path: Path, run_root: Path) -> dict[str, Any]:
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    item_dir = run_root / item_id
    row_path = item_dir / "row.json"
    if row_path.exists():
        return json.loads(row_path.read_text(encoding="utf-8"))
    out = item_dir / "out"
    work = data_root() / "tmp" / "h-work" / item_id
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-c", "from firmbom.cli import main; raise SystemExit(main())", "scan", str(image),
           "-o", str(out), "-f", "json", "tree", "-w", str(work), "--timeout", "60"] + pack_args()[0]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO / "src") + os.pathsep + env.get("PYTHONPATH", "")
    so_path, se_path = item_dir / "stdout.txt", item_dir / "stderr.txt"
    peak_rss = 0
    peak_disk = 0
    killed = False
    t0 = time.monotonic()
    last_disk = -1e9
    with open(so_path, "wb") as so, open(se_path, "wb") as se:
        p = subprocess.Popen(cmd, stdout=so, stderr=se, env=env)
        try:
            proc = psutil.Process(p.pid)
        except psutil.Error:
            proc = None
        while True:
            rc = p.poll()
            now = time.monotonic()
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
            if now - last_disk >= DISK_POLL_S:
                peak_disk = max(peak_disk, _dir_size(work))
                last_disk = now
            if rc is not None:
                break
            if now - t0 > HARD_KILL_S:
                killed = True
                if proc is not None:
                    _kill_tree(proc)
                p.wait()
                break
            time.sleep(POLL_S)
    wall = time.monotonic() - t0
    peak_disk = max(peak_disk, _dir_size(work))
    shutil.rmtree(work, ignore_errors=True)
    rc = p.returncode
    stderr_text = se_path.read_text(encoding="utf-8", errors="replace")
    stdout_text = so_path.read_text(encoding="utf-8", errors="replace")
    traceback = "Traceback (most recent call last)" in stderr_text or "Traceback (most recent call last)" in stdout_text
    st = _scan_status(out)
    failures = []
    if traceback:
        failures.append("traceback")
    # exit 4 is firmbom's "finished, result not complete": correct when the scan itself says partial. The
    # exit code and the scan's verdict must agree either way (exit 0 on a partial scan is a failure too).
    partial = st.get("complete") is False
    if killed or rc is None or rc not in (0, INCOMPLETE_EXIT) and rc not in POLICY_EXIT_CODES:
        failures.append("nonzero_exit")
    elif (rc == INCOMPLETE_EXIT) != partial and st.get("present"):
        failures.append("exit_status_mismatch")
    if wall > TIME_LIMIT_S or killed:
        failures.append("time")
    if peak_rss > MEM_LIMIT:
        failures.append("memory")
    if peak_disk > DISK_LIMIT:
        failures.append("disk")
    silent = bool(st.get("present") and st.get("complete") is True
                  and ((st.get("limits_hit") or 0) > 0 or (st.get("errors") or 0) > 0))
    missing_required = [m for m in truth.get("must_find", [])
                        if not any(n.endswith(m) for n in st.get("member_names", []))]
    row = {
        "id": item_id, "handler": truth["handler"], "trap": truth["trap"], "exit": rc, "killed": killed,
        "wall_s": round(wall, 1), "peak_rss_mb": round(peak_rss / 2 ** 20, 1),
        "peak_disk_mb": round(peak_disk / 2 ** 20, 1), "traceback": traceback,
        "scan_json": st.get("present", False), "limits_hit": st.get("limits_hit"), "errors": st.get("errors"),
        "scan_complete": st.get("complete"), "silent_incomplete": silent,
        "missing_required": missing_required, "failures": failures,
        "stderr_tail": stderr_text[-600:] if failures else "",
    }
    item_dir.mkdir(parents=True, exist_ok=True)
    row_path.write_text(json.dumps(row, indent=1, sort_keys=True), encoding="utf-8")
    return row


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, float]:
    if tool != "firmbom":
        raise SystemExit("corpus H scores firmbom only (no baseline tool has a hostile-input runner)")
    selected = [(i, img, tr) for i, img, tr in corpus.items() if split_of(CORPUS, i) == split]
    run_root = runs_dir(CORPUS, tool, commit)
    workers = int(os.environ.get("H_WORKERS", DEFAULT_WORKERS))
    rows: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(run_item, i, img, tr, run_root) for i, img, tr in selected]
        for f in futs:
            rows.append(f.result())
    fails = [r for r in rows if r["failures"]]
    metrics = {
        "H.failures": float(len(fails)),
        "H.items_run": float(len(rows)),
        "H.traceback_items": float(sum(r["traceback"] for r in rows)),
        "H.nonzero_exit_items": float(sum("nonzero_exit" in r["failures"] for r in rows)),
        "H.exit_status_mismatch": float(sum("exit_status_mismatch" in r["failures"] for r in rows)),
        "H.time_breaches": float(sum("time" in r["failures"] for r in rows)),
        "H.memory_breaches": float(sum("memory" in r["failures"] for r in rows)),
        "H.disk_breaches": float(sum("disk" in r["failures"] for r in rows)),
        "H.silent_incomplete": float(sum(r["silent_incomplete"] for r in rows)),
        "H.missing_scan_json": float(sum(not r["scan_json"] for r in rows)),
        "H.required_member_missing": float(sum(bool(r["missing_required"]) for r in rows)),
    }
    detail = {"split": split, "commit": commit, "rows": sorted(rows, key=lambda r: r["id"])}
    d = results_dir(split, commit)
    d.mkdir(parents=True, exist_ok=True)
    with open(d / "H_items.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "handler", "trap", "exit", "wall_s", "peak_rss_mb", "peak_disk_mb", "traceback",
                    "silent_incomplete", "failures"])
        for r in detail["rows"]:
            w.writerow([r["id"], r["handler"], r["trap"], r["exit"], r["wall_s"], r["peak_rss_mb"],
                        r["peak_disk_mb"], r["traceback"], r["silent_incomplete"], ";".join(r["failures"])])
    _save_result(split, commit, "H", metrics, detail=detail)
    return metrics
