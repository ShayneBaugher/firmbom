"""Container-side runner for the corpus G baselines (unblob, binwalk). Stdlib only.

Runs inside the baseline's own image, extracts one image into a directory on the container's Linux filesystem
(so that symlinks survive), then walks that directory and writes one JSON row per entry:
``{"path", "kind", "sha256", "size", "link_target"}`` with paths relative to the extraction directory's parent,
so that the container prefix (``image.tar_extract/``) stays in the path for the matcher to choose.

Usage (inside the container):
    python3 _g_baseline.py unblob  IMAGE WORKDIR ROWS_OUT
    python3 _g_baseline.py binwalk IMAGE WORKDIR ROWS_OUT
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def walk_rows(extract_root: str) -> list[dict]:
    base = os.path.dirname(extract_root.rstrip("/"))
    rows = []
    for dp, dns, fns in os.walk(extract_root):
        for n in dns:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, base)
            if os.path.islink(p):
                rows.append({"path": rel, "kind": "symlink", "link_target": os.readlink(p)})
            else:
                rows.append({"path": rel, "kind": "dir"})
        for n in fns:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, base)
            if os.path.islink(p):
                rows.append({"path": rel, "kind": "symlink", "link_target": os.readlink(p)})
            elif os.path.isfile(p):
                rows.append({"path": rel, "kind": "file", "size": os.path.getsize(p), "sha256": sha256(p)})
            else:
                rows.append({"path": rel, "kind": "other"})
    return rows


def run_unblob(image: str, workdir: str) -> dict:
    cmd = ["unblob", "--extract-dir", os.path.join(workdir, "extract"), "--force", image]
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    return {"cmd": cmd, "exit": p.returncode, "seconds": round(time.time() - t0, 1),
            "stderr_tail": p.stderr[-2000:]}


def run_binwalk(image: str, workdir: str) -> dict:
    # binwalk v3: -e extracts, -M recurses into what it extracts; output goes to <image>.extracted next to the
    # input, so the image is copied into the work directory first.
    local = os.path.join(workdir, os.path.basename(image))
    shutil.copyfile(image, local)
    cmd = ["binwalk", "-e", "-M", "-q", local]
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=workdir, timeout=3600)
    src = os.path.join(workdir, os.path.basename(image) + ".extracted")
    dst = os.path.join(workdir, "extract")
    if os.path.isdir(src):
        os.rename(src, dst)
    return {"cmd": cmd, "exit": p.returncode, "seconds": round(time.time() - t0, 1),
            "stderr_tail": p.stderr[-2000:]}


def main(argv: list[str]) -> int:
    tool, image, workdir, rows_out = argv[1], argv[2], argv[3], argv[4]
    if os.path.isdir(workdir):
        shutil.rmtree(workdir)
    os.makedirs(workdir)
    run = run_unblob(image, workdir) if tool == "unblob" else run_binwalk(image, workdir)
    extract = os.path.join(workdir, "extract")
    if os.path.isdir(extract):
        # rows are relative to the work directory, so the extraction directory name is part of each path
        rows = walk_rows(extract)
    else:
        rows = []
    with open(rows_out, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(os.path.join(os.path.dirname(rows_out), "baseline_run.json"), "w", encoding="utf-8") as f:
        json.dump({**run, "rows": len(rows), "extract_dir_present": os.path.isdir(extract)}, f, indent=1)
    print(json.dumps({**run, "rows": len(rows)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
