"""Scan one sample with firmbom and print its content manifest as JSON (run with ``python -I``).

    python -I bench/fuzzall/fb_one.py SAMPLE WORKDIR

Output: {"root_fmt", "secs", "limits_hit", "nodes", "files": [[path, size, sha256], ...]}; the manifest lists every
file node with content (an archive's members, carved regions and the sample itself included), so a reference tool's
output file counts as found when its sha256 is anywhere in the tree."""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"
sys.path.insert(0, str(SRC))

from firmbom.extract.base import Limits  # noqa: E402
from firmbom.extract.engine import Extractor  # noqa: E402


def main() -> int:
    sample, work = Path(sys.argv[1]), Path(sys.argv[2])
    shutil.rmtree(work, ignore_errors=True)
    t0 = time.time()
    kw = {}
    if os.environ.get("FB_RATIO_FLOOR"):  # a differential of sparse images (a 47 KB xz of a 128 MB volume) needs more
        kw["ratio_floor_bytes"] = int(os.environ["FB_RATIO_FLOOR"])
    ex =Extractor(work, Limits(container_timeout_s=240, max_total_bytes=4 << 30, max_container_bytes=2 << 30, **kw))
    err = ""
    try:
        tree = ex.scan(sample)
    except Exception as e:  # noqa: BLE001 - the harness records any failure of the engine
        err = f"{type(e).__name__}: {e}"
        tree = ex.tree
    files = []
    for n in tree.nodes:
        if n.kind == "file" and n.sha256 and (n.size or 0) > 0:
            files.append([n.path, n.size, n.sha256])
    out = {"root_fmt": tree.nodes[0].fmt if tree.nodes else None, "secs": round(time.time() - t0, 1),
           "limits_hit": list(tree.stats.limits_hit)[:10], "nodes": len(tree.nodes), "error": err, "files": files}
    print(json.dumps(out))
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
