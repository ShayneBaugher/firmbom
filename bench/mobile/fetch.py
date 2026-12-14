"""Download the mobile bench corpus (corpus.json) into DEST/<name>/<file> and check each SHA-256.

    python bench/mobile/fetch.py DEST [--only app ...]

The binaries are public releases (F-Droid, GitHub); they are never committed. A file that is already there with
the right hash is not downloaded again.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dest", type=Path)
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args(argv)
    bad = 0
    for app in json.loads((HERE / "corpus.json").read_text(encoding="utf-8"))["apps"]:
        if a.only and app["name"] not in a.only:
            continue
        target = a.dest / app["name"] / app["file"]
        target.parent.mkdir(parents=True, exist_ok=True)
        if not (target.exists() and _sha256(target) == app["sha256"]):
            req = urllib.request.Request(app["url"], headers={"User-Agent": "firmbom-bench"})
            with urllib.request.urlopen(req, timeout=120) as r, target.open("wb") as out:
                while chunk := r.read(1 << 20):
                    out.write(chunk)
        ok = _sha256(target) == app["sha256"]
        bad += not ok
        print(f"{app['name']:14} {'ok' if ok else 'HASH MISMATCH'}  {target}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
