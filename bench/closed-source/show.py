"""Print one image's truth next to firmbom's components (for adjudicating differences).

    python bench/closed-source/show.py SCANS_DIR NAME [--truth DIR] [--all]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def _props(c):
    return {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}


def _walk(cs):
    for c in cs or []:
        yield c
        yield from _walk(c.get("components"))


def main() -> None:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser()
    ap.add_argument("scans", type=Path)
    ap.add_argument("name")
    ap.add_argument("--truth", type=Path, default=here / "truth")
    ap.add_argument("--all", action="store_true", help="also list unattributed groups and crypto assets")
    a = ap.parse_args()
    t = json.loads((a.truth / f"{a.name}.cdx.json").read_text(encoding="utf-8"))
    print("== truth")
    for c in _walk(t.get("components")):
        p = _props(c)
        print(f"  [{p.get('truth:class', '?')[:6]}] {c.get('name')}@{c.get('version') or '-'}  "
              f"<{p.get('truth:linkage', '')}> {(p.get('truth:version_basis') or '')[:90]}")
    o = json.loads((a.scans / a.name / "sbom.cdx.json").read_text(encoding="utf-8"))
    print("== firmbom")
    for c in _walk(o.get("components")):
        p = _props(c)
        grp = (p.get("firmbom:origin_basis") or "").startswith("unattributed")
        if not a.all and (grp or c.get("type") in ("cryptographic-asset", "data", "device", "file")):
            continue
        ev = "; ".join(m.get("value", "")[:110] for i in (c.get("evidence") or {}).get("identity", [])
                       for m in i.get("methods", []))
        occ = [x.get("location") for x in (c.get("evidence") or {}).get("occurrences", [])][:2]
        print(f"  {'G' if grp else ' '} {c.get('name')}@{c.get('version') or '-'} ({c.get('type')}) {occ}\n      {ev[:300]}")


if __name__ == "__main__":
    main()
