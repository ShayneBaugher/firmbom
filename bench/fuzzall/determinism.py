"""Determinism sweep: scan every sample twice in separate processes and separate work directories and compare.

    python -m bench.fuzzall.determinism LIST.txt OUT.json WORK [--jobs N] [--timeout S]
    python -I bench/fuzzall/determinism.py --child SAMPLE WORKDIR      (internal: prints one JSON line)

LIST.txt holds one sample path per line (a ``.gz`` seed is decompressed into the work directory first). The child
scans with ``Extractor`` under the same limits as ``fb_one.py`` and prints, per node, a digest of every field of the
tree node (id, path, kind, parent, size, sha256, fmt, link target, mode, root, rel, extracted, meta) and one of
the engine's errors, warnings and limits. A sample is *stable* when both runs print the same digest; a sample that hit
a time limit is reported separately (a limit that fires is allowed to differ). Differences are listed by node path and
field so that the handler at fault can be found. Output keyed by sample path, so an interrupted run resumes."""

from __future__ import annotations

import gzip
import hashlib
import json
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parents[1] / "src"
FIELDS = ("id", "path", "kind", "parent", "size", "sha256", "fmt", "link_target", "mode", "root", "rel", "extracted",
          "meta")


def child(sample: str, work: str) -> int:
    sys.path.insert(0, str(SRC))
    from firmbom.extract.base import Limits
    from firmbom.extract.engine import Extractor
    w = Path(work)
    shutil.rmtree(w, ignore_errors=True)
    w.mkdir(parents=True)
    src = Path(sample)
    if src.suffix == ".gz" and ".bin" in src.name:
        dst = w / "input.bin"
        dst.write_bytes(gzip.decompress(src.read_bytes()))
        src = dst
    ex = Extractor(w / "out", Limits(container_timeout_s=120, max_total_bytes=1 << 30, max_container_bytes=1 << 30))
    err = ""
    try:
        tree = ex.scan(src)
    except Exception as e:  # noqa: BLE001 - recorded
        err = f"{type(e).__name__}: {e}"
        tree = ex.tree
    nodes = {}
    for n in tree.nodes:
        rec = {f: getattr(n, f, None) for f in FIELDS}
        nodes[n.path] = hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()[:16]
    st = tree.stats
    extra = json.dumps({"errors": st.errors, "limits_hit": sorted(map(str, st.limits_hit)),
                        "warnings": getattr(st, "warnings", None)}, sort_keys=True, default=str)
    print(json.dumps({"err": err, "nodes": nodes, "extra": hashlib.sha256(extra.encode()).hexdigest()[:16],
                      "limits": sorted(map(str, st.limits_hit)), "extra_text": extra[:600]}))
    shutil.rmtree(w, ignore_errors=True)
    return 0


def run_child(sample: str, work: str, timeout: float) -> dict:
    try:
        p = subprocess.run([sys.executable, "-I", str(Path(__file__)), "--child", sample, work], capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"timeout": True}
    lines = p.stdout.strip().splitlines()
    if not lines or not lines[-1].startswith("{"):
        return {"crash": f"rc={p.returncode} {p.stderr[-300:]}"}
    return json.loads(lines[-1])


def one(sample: str, work: str, timeout: float) -> dict:
    t0 = time.time()
    a = run_child(sample, work + "-a", timeout)
    b = run_child(sample, work + "-b", timeout)
    rec: dict = {"secs": round(time.time() - t0, 1)}
    if "timeout" in a or "timeout" in b:
        rec["status"] = "timeout"
    elif "crash" in a or "crash" in b:
        rec["status"] = "crash"
        rec["detail"] = (a.get("crash") or b.get("crash"))
    elif a["nodes"] == b["nodes"] and a["extra"] == b["extra"]:
        rec["status"] = "limit" if a["limits"] else "stable"
        rec["nodes"] = len(a["nodes"])
    else:
        rec["status"] = "limit-differs" if a["limits"] or b["limits"] else "DIFFERS"
        na, nb = a["nodes"], b["nodes"]
        rec["only_a"] = sorted(set(na) - set(nb))[:8]
        rec["only_b"] = sorted(set(nb) - set(na))[:8]
        rec["changed"] = sorted(p for p in set(na) & set(nb) if na[p] != nb[p])[:8]
        if a["extra"] != b["extra"]:
            rec["extra_a"], rec["extra_b"] = a["extra_text"], b["extra_text"]
    return rec


def main(argv: list[str]) -> int:
    if argv and argv[0] == "--child":
        return child(argv[1], argv[2])
    lst, outp, work = argv[0], argv[1], argv[2]
    jobs = int(argv[argv.index("--jobs") + 1]) if "--jobs" in argv else 2
    timeout = float(argv[argv.index("--timeout") + 1]) if "--timeout" in argv else 300
    res = json.loads(Path(outp).read_text(encoding="utf-8")) if Path(outp).exists() else {}
    samples = [s for s in Path(lst).read_text(encoding="utf-8").split("\n") if s.strip() and s not in res]

    def task(ix_s):
        ix, s = ix_s
        return s, one(s, str(Path(work) / f"w{ix}"), timeout)

    done = 0
    with ThreadPoolExecutor(jobs) as pool:
        for s, rec in pool.map(task, enumerate(samples)):
            res[s] = rec
            done += 1
            if done % 10 == 0:
                Path(outp).write_text(json.dumps(res), encoding="utf-8")
    Path(outp).write_text(json.dumps(res), encoding="utf-8")
    from collections import Counter
    print(Counter(r["status"] for r in res.values()))
    for s, r in sorted(res.items()):
        if r["status"] in ("DIFFERS", "crash"):
            print(s, json.dumps(r)[:400])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
