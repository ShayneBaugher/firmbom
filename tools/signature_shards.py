"""Signature shards (data/signatures/<letter>.json): their format, and the split of a single signatures.json.

Every shard is a JSON list with one entry per line: the entries whose id starts with the shard's letter (ids that
start with a digit are in ``0-9.json``), in the order they were written. ``analyze.rules.index.read_entries``
concatenates the shards in file-name order; ``tools/rules_check.py`` checks each entry is in its shard.

    python tools/signature_shards.py --check    # every shard is in the canonical one-entry-per-line form
    python tools/signature_shards.py --format   # rewrite the shards in that form
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "src" / "firmbom" / "data"
SHARDS = DATA / "signatures"


def dumps(entries: list[dict]) -> str:
    """The canonical text of a shard: one entry per line."""
    if not entries:
        return "[]\n"
    return "[\n" + ",\n".join(json.dumps(e, ensure_ascii=False) for e in entries) + "\n]\n"


def shard_name(signature_id: str) -> str:
    """The shard an entry belongs in, by the first character of its id."""
    first = signature_id[:1].lower()
    return f"{first}.json" if first.isalpha() else "0-9.json"


def split(single: Path, out: Path) -> dict[str, int]:
    entries = json.loads(single.read_text(encoding="utf-8"))
    by: dict[str, list[dict]] = {}
    for e in entries:
        by.setdefault(shard_name(e["id"]), []).append(e)
    out.mkdir(parents=True, exist_ok=True)
    for name, es in by.items():
        (out / name).write_text(dumps(es), encoding="utf-8", newline="\n")
    return {c: len(es) for c, es in sorted(by.items())}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    bad = []
    for p in sorted(SHARDS.glob("*.json")):
        text = p.read_text(encoding="utf-8")
        canon = dumps(json.loads(text))
        if text != canon:
            bad.append(p)
            if "--format" in argv:
                p.write_text(canon, encoding="utf-8", newline="\n")
    if "--check" in argv and bad:
        for p in bad:
            print(f"{p.relative_to(ROOT)}: not in the one-entry-per-line form (python tools/signature_shards.py --format)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
