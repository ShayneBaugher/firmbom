"""Replay findings of a fuzzall run, each in a fresh process: ``python bench/fuzzall/replay.py OUT_ROOT [kind ...]``.

For every ``OUT_ROOT/<handler>/findings/<kind>-<sha>.bin`` of the wanted kinds (default: hang crash memory untyped
budget) the handler's probe and extract run on the bytes at offset 0 with the fuzzer's tight limits; the line printed
says how long it took and what was raised, so a "hang" the machine's load caused (replays in a fraction of a second)
is told from a real one (replays slow). Run with ``python -I``."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"

CHILD = r'''
import sys, time, tempfile, traceback
sys.path.insert(0, sys.argv[3])
from pathlib import Path
from firmbom.extract import base
from firmbom.extract.registry import handlers
h = [x for x in handlers() if x.name == sys.argv[1]][0]
p = Path(sys.argv[2])
d = Path(tempfile.mkdtemp(dir=sys.argv[4]))
(d / "w").mkdir()
lim = base.Limits(max_container_bytes=64 << 20, max_entries_per_container=20000)
t0 = time.time()
try:
    with open(p, "rb") as f:
        m = h.probe(f, 0, p.stat().st_size)
    t1 = time.time() - t0
    if m is None:
        print(f"probe-none {t1:.2f}s"); raise SystemExit
    ctx = base.ExtractContext(base.BlobStore(d / "bs"), lim, d / "w", deadline=time.monotonic() + 60, source_length=p.stat().st_size)
    h.extract(p, 0, m.length if m.length is not None else m.info.get("region_len"), ctx, m)
    print(f"ok {time.time()-t0:.2f}s entries={len(ctx.entries)} warnings={len(ctx.warnings)}")
except SystemExit:
    pass
except BaseException as e:
    tb = traceback.extract_tb(e.__traceback__)[-1]
    print(f"raised {type(e).__name__}: {str(e)[:100]} at {Path(tb.filename).name}:{tb.lineno} after {time.time()-t0:.2f}s")
'''


def main(argv: list[str]) -> int:
    root = Path(argv[0])
    kinds = tuple(argv[1:]) or ("hang", "crash", "memory", "untyped", "budget", "path")
    tmp = root / ".replay"
    tmp.mkdir(exist_ok=True)
    for fdir in sorted(root.glob("*/findings")):
        for j in sorted(fdir.glob("*.json")):
            kind = j.name.split("-")[0]
            if kind not in kinds:
                continue
            binp = j.with_suffix(".bin")
            handler = json.loads(j.read_text(encoding="utf-8"))["handler"]
            try:
                p = subprocess.run([sys.executable, "-I", "-c", CHILD, handler, str(binp), str(SRC), str(tmp)],
                                   capture_output=True, text=True, timeout=120)
                out = (p.stdout.strip() or p.stderr.strip()[-200:]) + f" rc={p.returncode}"
            except subprocess.TimeoutExpired:
                out = "REPLAY TIMEOUT (a real hang)"
            print(f"{handler:20} {j.stem:28} {out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
