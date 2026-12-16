"""python -m bench.fuzzall [HANDLER ...|all] --seconds N --seed S --out DIR [--hang-seconds 10] [--mem-mib 1024]
[--fresh] [--skip NAME ...]

Runs the structured schedule (bench/fuzzall/schedule.py) over each named handler (default: every registered one) with
a per-handler time budget and a per-input hang and memory limit. See driver.py. The differential-testing tools are
``python -m bench.fuzzall.diff`` (diff.py)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.fuzzall")
    ap.add_argument("handlers", nargs="*", default=["all"])
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", required=True)
    ap.add_argument("--hang-seconds", type=float, default=10.0)
    ap.add_argument("--mem-mib", type=int, default=1024)
    ap.add_argument("--fresh", action="store_true", help="forget earlier progress and findings")
    ap.add_argument("--skip", nargs="*", default=[])
    ap.add_argument("--seed-dir", nargs="*", default=[], help="extra directories of sample files to cut seeds from")
    a = ap.parse_args(argv)
    from bench.fuzz import registry_names

    from .driver import run_all
    names = registry_names() if a.handlers == ["all"] else a.handlers
    names = [n for n in names if n not in set(a.skip)]
    run_all(names, seconds=a.seconds, seed=a.seed, out_root=Path(a.out), hang_seconds=a.hang_seconds,
            mem_mib=a.mem_mib, fresh=a.fresh, seed_dirs=a.seed_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
