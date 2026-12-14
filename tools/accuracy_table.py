"""Print the README's accuracy table from bench/ledger.jsonl (the latest tuning score of each headline metric).

    python tools/accuracy_table.py            # markdown table on stdout
    python tools/accuracy_table.py --check    # exit 1 if README.md's table differs from the ledger

The README holds the table between ``<!-- accuracy:start -->`` and ``<!-- accuracy:end -->``; ``--write``
replaces it. Held-out (gate) scores, when the ledger has them, are shown instead of tuning scores.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "bench" / "ledger.jsonl"
README = ROOT / "README.md"
START, END = "<!-- accuracy:start -->", "<!-- accuracy:end -->"

# metric id -> (what it measures, how to print it)
HEADLINE = {
    "A.name_version_recall": ("Linux distribution images, package database removed: packages named with the right version", "pct"),
    "A.wrong_rate": ("... of those, reported with a wrong version", "pct"),
    "B.name_version_recall": ("OpenWrt and Buildroot images: packages with the right version", "pct"),
    "B.wrong_rate": ("... reported with a wrong version", "pct"),
    "C.component_recall": ("Static stripped programs: linked libraries found", "pct"),
    "C.exact_version": ("... with the exact release", "pct"),
    "D.module_recall": ("RTOS builds (Zephyr, ESP-IDF): modules found", "pct"),
    "D.wrong_rate": ("... with a wrong version", "pct"),
    "F.recall": ("Vulnerabilities on distribution images: tracker CVEs found", "pct"),
    "F.precision": ("... findings that are right", "pct"),
}


def latest() -> dict[str, dict]:
    best: dict[str, dict] = {}
    for line in LEDGER.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("event") not in ("tuning-score", "gate") or "metrics" not in row:
            continue
        held = row.get("event") == "gate" or row.get("split") == "heldout"
        label = str(row.get("label") or "")
        packs = "pack" in label or "+kb" in label  # a run with knowledge packs installed: reported apart
        for k, v in row["metrics"].items():
            if k not in HEADLINE or not isinstance(v, (int, float)):
                continue
            if packs:
                k = k + PACKS
            cur = best.get(k)
            key = (held, row.get("at", ""))
            if cur is None or key >= cur["key"]:
                best[k] = {"key": key, "value": v, "at": row.get("at", "")[:10], "commit": row.get("commit", ""),
                           "split": "held-out" if held else "tuning"}
    return best


PACKS = "+packs"
WITH_PACKS = ("A.name_version_recall", "A.wrong_rate")


def table() -> str:
    b = latest()
    out = ["| Measure | Value | Split | Commit | Date |", "|---|---|---|---|---|"]
    rows = dict(HEADLINE)
    for k in WITH_PACKS:
        rows[k + PACKS] = (HEADLINE[k][0] + ", with knowledge packs installed", HEADLINE[k][1])
    for k, (label, fmt) in rows.items():
        if k not in b:
            out.append(f"| {label} (`{k}`) | not measured | | | |")
            continue
        r = b[k]
        val = f"{r['value'] * 100:.1f}%" if fmt == "pct" and r["value"] <= 1 else str(r["value"])
        out.append(f"| {label} (`{k}`) | {val} | {r['split']} | `{r['commit'][:8]}` | {r['at']} |")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args(argv)
    t = table()
    if not (a.check or a.write):
        sys.stdout.write(t)
        return 0
    text = README.read_text(encoding="utf-8")
    i, j = text.find(START), text.find(END)
    if i < 0 or j < i:
        print("README.md has no accuracy markers", file=sys.stderr)
        return 1
    new = text[: i + len(START)] + "\n" + t + text[j:]
    if a.check:
        return 0 if new == text else 1
    README.write_text(new, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
