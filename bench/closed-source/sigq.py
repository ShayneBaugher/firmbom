"""List signature entries whose id or name contains any of the given words (a lookup aid for adjudication).

    python bench/closed-source/sigq.py WORD [WORD ...] [--full]
"""
import json
import sys
from pathlib import Path

args = [a for a in sys.argv[1:] if not a.startswith("--")]
full = "--full" in sys.argv
sigs = [e for p in sorted((Path(__file__).resolve().parents[2] / "src/firmbom/data/signatures").glob("*.json"))
        for e in json.loads(p.read_text(encoding="utf-8"))]
for s in sigs:
    if any(w.lower() in s["id"].lower() or w.lower() in s["name"].lower() for w in args):
        if full:
            print(json.dumps(s, ensure_ascii=False))
            continue
        print(f"{s['id']:26} name={s['name']:24} req={s.get('requires_version')} pats={len(s.get('patterns') or [])} "
              f"mk={(s.get('markers') or [])[:3]} min={s.get('markers_min')} vf={s.get('version_formats')} "
              f"hints={s.get('hint_files')}")
