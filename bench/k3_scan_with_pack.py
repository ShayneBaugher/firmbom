"""K3: scan one A tuning item with known-file packs, into the A run directory of a label.

The A scorer scans with no extra arguments, so the packs (--known-files) are not in its runs. This scans the same
image the same way, plus ``--known-files`` for the packs given, and records those packs in ``packs.txt`` beside the
scan. It never touches an item that is not in the tuning split.

usage: k3_scan_with_pack.py <label> <item> <pack.json> [<pack.json> ...]
"""
from __future__ import annotations

import sys
from pathlib import Path

from bench import common
from bench.corpora import A as corpus_a
from bench.scorers import A

CORPUS = A.CORPUS


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    label, item, packs = argv[0], argv[1], [Path(p) for p in argv[2:]]
    if item not in {i for i, _img, _tr in A._items("tuning")}:
        print(f"{item}: not a tuning item of A", file=sys.stderr)
        return 2
    for p in packs:
        if not p.is_file():
            print(f"{p}: no such pack", file=sys.stderr)
            return 2
    img = next(img for i, img, _tr in corpus_a.items() if i == item)
    run = common.runs_dir(CORPUS, "firmbom", label) / item
    if (run / "scan.json").exists():
        print(item, "already scanned under", label)
        return 1
    rec = common.run_firmbom(img, run, args=["--known-files", *map(str, packs)])
    (run / "packs.txt").write_text("\n".join(str(p) for p in packs) + "\n", encoding="utf-8", newline="\n")
    print(item, "exit", rec["exit"], "seconds", rec["seconds"], flush=True)
    return 0 if rec["exit"] in (0, 4) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
