"""Scan the odd-input set (bench/odd/build.py) and record, per file, whether firmbom opened, named or lost it.

    python bench/odd/measure.py [--set D:\\...\\odd] [--jobs 3] [--only squashfs] [--out result.json]

States per file:
  opened   every expected file hash is present among the scan's blobs
  partial  some of them are (truncated inputs: the head of the image survives)
  named    no expected hash, but a node carries the expected format (fmt, carve hint or unextracted-container entry)
  lost     none of the above
For control files (random data, compressed random data) the expected answer is "no find": ``false_find`` counts
containers firmbom opened inside them beyond the outer compression layer; ``clean`` is True when there are none.
Every row also records scan seconds, the unknown-region marks (gaps, unknown_blob) and any transform / header notes
the salvage lane records in node meta (so the table shows what was explained, not only the verdict).
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

DEFAULT_SET = Path(r"D:\firmbom-work\ux\dl\salvage\odd")
OUTER_OK = {"xz", "zstd", "gzip", "bzip2", "lzma", "deflate", "zlib", "raw-deflate", "raw-lzma"}


def _scan(job: tuple[str, dict, str, str]) -> dict:
    key, entry, root, work = job
    from firmbom.extract.base import Limits
    from firmbom.extract.engine import Extractor

    path = Path(root) / entry["path"]
    wd = Path(work) / key
    shutil.rmtree(wd, ignore_errors=True)
    t0 = time.monotonic()
    c0 = time.process_time()
    ex = Extractor(wd, Limits(container_timeout_s=60.0, max_probe_seconds=60.0), isolate=False)
    row: dict = {"key": key, "fmt": entry["fmt"], "variant": entry["variant"]}
    try:
        tree = ex.scan_dir(path) if entry["kind"] == "dir" else ex.scan(path)
    except Exception as e:  # noqa: BLE001 - recorded, the measurement goes on
        row.update(state="error", error=f"{type(e).__name__}: {e}"[:200], seconds=round(time.monotonic() - t0, 2))
        return row
    row["seconds"] = round(time.monotonic() - t0, 2)
    row["cpu"] = round(time.process_time() - c0, 2)
    hashes = {n.sha256 for n in tree.nodes if n.sha256}
    expect = set(entry["expect"])
    got = len(expect & hashes)
    want = entry["expect_fmt"]
    fmts = {n.fmt for n in tree.nodes if n.fmt}
    fmts |= {n.meta.get("format_hint") for n in tree.nodes if n.meta.get("format_hint")}
    fmts |= {u.get("format") for u in tree.stats.unextracted_containers}
    if want is None:  # control: nothing to find
        opened = [n for n in tree.nodes if n.parent is not None and n.kind == "file" and n.extracted
                  and n.fmt not in OUTER_OK]
        carved = [n for n in tree.nodes if n.meta.get("carved_from") and n.extracted and n.fmt not in OUTER_OK]
        row["false_find"] = len(opened) + len(carved)
        row["false_fmts"] = sorted({n.fmt for n in opened + carved if n.fmt})[:6]
        row["state"] = "clean" if not row["false_find"] else "FALSE_FIND"
    elif got == len(expect):
        row["state"] = "opened"
    elif got:
        row["state"] = "partial"
    elif want in fmts:
        row["state"] = "named"
    else:
        row["state"] = "lost"
    row["hashes"] = f"{got}/{len(expect)}"
    row["nodes"] = len(tree.nodes)
    notes: dict = {}
    for n in tree.nodes:
        for k in ("transform", "vendor_header", "salvage", "unknown_blob", "unknown_regions", "xor_key", "magic_patched"):
            if k in n.meta:
                notes.setdefault(k, n.meta[k] if k != "unknown_regions" else len(n.meta[k]))
    if notes:
        row["notes"] = notes
    row["limits_hit"] = len(tree.stats.limits_hit)
    return row


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", type=Path, default=DEFAULT_SET)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--only", default="", help="comma list of formats (or 'control')")
    ap.add_argument("--variants", default="", help="comma list of variants")
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args()
    man = json.loads((a.set / "manifest.json").read_text())["files"]
    only = {x for x in a.only.split(",") if x}
    var = {x for x in a.variants.split(",") if x}
    work = a.set / "work"
    jobs = [(k, v, str(a.set), str(work)) for k, v in sorted(man.items())
            if (not only or v["fmt"] in only) and (not var or v["variant"] in var)]
    t0 = time.monotonic()
    with ProcessPoolExecutor(a.jobs) as pool:
        rows = list(pool.map(_scan, jobs))
    wall = time.monotonic() - t0
    summary: dict[str, dict[str, int]] = {}
    for r in rows:
        summary.setdefault(r["variant"], {}).setdefault(r["state"], 0)
        summary[r["variant"]][r["state"]] += 1
    print(f"{'variant':14} " + "  ".join(f"{s:>9}" for s in ("opened", "partial", "named", "lost", "clean", "FALSE_FIND", "error")))
    for v in sorted(summary, key=lambda x: (x.startswith("control") or x not in ("plain",), x)):
        print(f"{v:14} " + "  ".join(f"{summary[v].get(s, 0):>9}" for s in ("opened", "partial", "named", "lost", "clean",
                                                                            "FALSE_FIND", "error")))
    tot = sum(r.get("seconds", 0) for r in rows)
    cpu = sum(r.get("cpu", 0) for r in rows)
    print(f"files {len(rows)}  scan seconds total {tot:.1f}  cpu seconds {cpu:.1f}  wall {wall:.1f}")
    if a.out:
        a.out.write_text(json.dumps({"rows": rows, "summary": summary, "scan_seconds": round(tot, 1), "cpu_seconds": round(cpu, 1)}, indent=1))
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
    main()
