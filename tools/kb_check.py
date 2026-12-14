"""Per-pack acceptance for an exact-layer build (knowledge-pack plan W3.1e).

    python tools/kb_check.py --root D:\\kb [--json out.json]

For every target of tools/kb_targets.json: the build status (``summary.json``), whether the pack exists and opens,
its packages and rows, its sha256, and the downloads that failed or were rejected (``manifests/<name>.json``). A
target is accepted when its build is done, its pack opens with at least one package, and failures plus rejections
are under 0.1% of the files selected. Exit 0 only when every target is accepted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_kb_all import TARGETS, name_of  # noqa: E402
from firmbom.knowledge import kbpack  # noqa: E402

MAX_FAILED_SHARE = 0.001


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check(root: Path, targets: list[dict], hash_packs: bool = True) -> list[dict]:
    summary_path = root / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
    rows = []
    for t in targets:
        name = name_of(t)
        s = summary.get(name) or {}
        r: dict = {"name": name, "status": s.get("status", "not built"), "problems": []}
        mpath = root / "manifests" / f"{name}.json"
        m = json.loads(mpath.read_text(encoding="utf-8")) if mpath.exists() else {}
        sel = int(m.get("files_selected") or 0)
        bad = int(m.get("files_failed") or 0) + int(m.get("files_rejected") or 0)
        r.update(selected=sel, failed=bad, failed_share=round(bad / sel, 5) if sel else None)
        pack = root / "packs" / f"{name}.kb"
        if pack.exists():
            try:
                pk = kbpack.Pack(pack)
                try:
                    info = pk.info()
                finally:
                    pk.close()
                r.update(packages=info["packages"], rows=sum(info["rows"].values()), created=info["created"],
                         mb=round(pack.stat().st_size / 1e6, 1))
                if hash_packs:
                    r["sha256"] = _sha256(pack)
                if not info["packages"]:
                    r["problems"].append("pack holds no package")
            except ValueError as exc:
                r["problems"].append(f"pack does not open: {exc}")
        else:
            r["problems"].append("no pack")
        if r["status"] != "done":
            r["problems"].append(f"build {r['status']}" + (f": {s['error'][:160]}" if s.get("error") else ""))
        if sel and bad / sel >= MAX_FAILED_SHARE:
            r["problems"].append(f"{bad} of {sel} downloads failed or rejected")
        r["accepted"] = not r["problems"]
        rows.append(r)
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--targets", type=Path, default=TARGETS)
    ap.add_argument("--only", nargs="+", help="target names or prefixes")
    ap.add_argument("--no-hash", action="store_true", help="skip hashing the packs")
    ap.add_argument("--json", type=Path, help="write the rows to this file")
    a = ap.parse_args(argv)
    targets = json.loads(a.targets.read_text(encoding="utf-8"))["targets"]
    if a.only:
        targets = [t for t in targets if any(name_of(t).startswith(o) for o in a.only)]
    rows = check(a.root, targets, not a.no_hash)
    for r in rows:
        mark = "ok " if r["accepted"] else "-- "
        print(f"{mark}{r['name']:40} {r.get('packages', '-'):>7} pkgs {r.get('rows', '-'):>8} rows "
              f"{r['failed']:>5}/{r['selected']:<6} failed  {'; '.join(r['problems'])}")
    print(f"{sum(r['accepted'] for r in rows)} of {len(rows)} targets accepted")
    if a.json:
        a.json.write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    return 0 if all(r["accepted"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
