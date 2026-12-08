"""Container-side runner for the corpus E open baseline (unblob). Stdlib only.

Runs inside ghcr.io/onekey-sec/unblob, extracts one vendor image, then lists the extracted tree as JSON lines, so the
host-side scorer (bench/scorers/E.py) can apply the same rootfs rule to the baseline as to firmbom.

Usage (inside the container):  python3 _e_unblob.py IMAGE OUTDIR
Writes OUTDIR/extract (the unblob output), OUTDIR/tree.jsonl and OUTDIR/run.json.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time


def walk(root: str) -> list[dict]:
    rows = []
    for dp, dns, fns in os.walk(root):
        for n in dns + fns:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                rows.append({"path": rel, "kind": "symlink", "link_target": os.readlink(p)})
            elif os.path.isdir(p):
                rows.append({"path": rel, "kind": "dir"})
            elif os.path.isfile(p):
                rows.append({"path": rel, "kind": "file", "size": os.path.getsize(p)})
    return rows


def main(argv: list[str]) -> int:
    image, outdir = argv[1], argv[2]
    # extract on the container's own filesystem: symlinks and device-like files do not survive a Windows bind mount
    work = "/tmp/e-unblob-work"
    shutil.rmtree(work, ignore_errors=True)
    extract = os.path.join(work, "extract")
    os.makedirs(outdir, exist_ok=True)
    cmd = ["unblob", "--extract-dir", extract, "--force", image]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
        code, err = p.returncode, p.stderr[-2000:]
    except subprocess.TimeoutExpired:
        code, err = -9, "timeout"
    rows = walk(extract) if os.path.isdir(extract) else []
    with open(os.path.join(outdir, "tree.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(os.path.join(outdir, "run.json"), "w", encoding="utf-8") as f:
        json.dump({"exit": code, "seconds": round(time.time() - t0, 1), "entries": len(rows),
                   "stderr_tail": err}, f, indent=1)
    print(json.dumps({"exit": code, "entries": len(rows)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
