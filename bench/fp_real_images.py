"""False-positive check of the weakness rules on real distro images (corpus A, tuning split).

Mature distro binaries are not ground truth: every finding here is a suspected false positive. The script opens each
image's rootfs tar, analyses every ELF file that imports a wanted API (identical files once, by sha256), and counts
per rule the binaries with at least one finding. Output: a table per image and per rule, the share of examined
binaries, and the findings' locations so each one can be read by hand.

Usage (from the worktree root, PYTHONPATH set to its src and root):
    python bench/fp_real_images.py [--out results.json] [--max-examples 40] [image-name ...]

Default images: debian12-armv7, alpine320-armv7, ubuntu2204-armv7. Only items whose split is "tuning" are used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tarfile
import time
from collections import defaultdict
from pathlib import Path

from bench.common import split_of
from bench.corpora import A
from firmbom.weakness.elfmap import parse
from firmbom.weakness.rules import RULES, WANTED, analyze_binary

DEFAULT_IMAGES = ["debian12-armv7", "alpine320-armv7", "ubuntu2204-armv7"]
MAX_BYTES = 64 << 20


def _items(names: list[str]) -> list[tuple[str, Path]]:
    found = {iid: img for iid, img, _tp in A.items() if split_of("A", iid) == "tuning"}
    missing = [n for n in names if n not in found]
    if missing:
        raise SystemExit(f"not tuning items of corpus A: {missing}")
    return [(n, Path(found[n])) for n in names]


def check_image(name: str, tar_path: Path, max_examples: int) -> dict:
    t0 = time.perf_counter()
    instructions = 0
    examined = 0
    deduplicated = 0
    skipped_partial = 0
    per_rule: dict[str, set[str]] = defaultdict(set)
    examples: dict[str, list[dict]] = defaultdict(list)
    seen: dict[str, dict | None] = {}
    with tarfile.open(tar_path) as tf:
        for m in sorted((m for m in tf.getmembers() if m.isfile()), key=lambda m: m.name):
            data = tf.extractfile(m).read(MAX_BYTES + 1)
            if data[:4] != b"\x7fELF" or len(data) > MAX_BYTES:
                continue
            elf = parse(data)
            if elf is None or not ({n for n in elf.dynsyms if n} & WANTED):
                continue  # no wanted import: not examined, and not counted as examined
            sha = hashlib.sha256(data).hexdigest()
            if sha in seen:
                deduplicated += 1
                rec = seen[sha]
            else:
                rec = analyze_binary(data, m.name, enabled=frozenset(RULES))
                seen[sha] = rec
                examined += 1
                instructions += rec["instructions"] if rec else 0
                if rec["analysis"].startswith("partial"):
                    skipped_partial += 1
            if rec is None:
                continue
            for f in rec["findings"]:
                per_rule[f["rule"]].add(m.name)
                if len(examples[f["rule"]]) < max_examples:
                    examples[f["rule"]].append({"path": m.name, "api": f["api"], "address": f["address"],
                                                "via": f.get("via")})
    rows = []
    for rule in sorted(RULES):
        n = len(per_rule.get(rule, ()))
        rows.append({"rule": rule, "cwe": RULES[rule]["cwe"], "binaries_flagged": n,
                     "share_of_examined": (n / examined) if examined else 0.0,
                     "examples": examples.get(rule, [])})
    seconds = time.perf_counter() - t0
    return {"image": name, "binaries_examined": examined, "binaries_deduplicated": deduplicated,
            "binaries_partial": skipped_partial, "instructions": instructions,
            "analysis_seconds": round(seconds, 1), "rules": rows}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.fp_real_images")
    ap.add_argument("images", nargs="*", default=DEFAULT_IMAGES)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--max-examples", type=int, default=40)
    args = ap.parse_args(argv)
    report = []
    for name, tar_path in _items(args.images):
        rep = check_image(name, tar_path, args.max_examples)
        report.append(rep)
        print(f"== {name}: examined {rep['binaries_examined']}, deduplicated {rep['binaries_deduplicated']}, "
              f"partial {rep['binaries_partial']}, instructions {rep['instructions']}, "
              f"seconds {rep['analysis_seconds']}")
        for r in rep["rules"]:
            print(f"   {r['rule']:<24} CWE-{r['cwe']:<4} flagged {r['binaries_flagged']:>4}  "
                  f"share {100 * r['share_of_examined']:.2f}%")
    if args.out:
        args.out.write_text(json.dumps(report, indent=1, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
