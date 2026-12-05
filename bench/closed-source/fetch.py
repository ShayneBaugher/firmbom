"""Download the closed-source corpus (corpus.json) and put each scan target in place.

    python bench/closed-source/fetch.py DEST

DEST/dl/<name>/<file> is the vendor download (SHA-256 checked); DEST/img/<name>/<scan file> the file firmbom
scans (extracted from the vendor zip when the download is a package). Only that one member is extracted.
"""
from __future__ import annotations

import hashlib
import json
import sys
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if len(argv) != 1:
        print(__doc__)
        return 2
    dest = Path(argv[0])
    corpus = json.loads((Path(__file__).parent / "corpus.json").read_text(encoding="utf-8"))
    bad = 0
    for im in corpus["images"]:
        fname = urllib.parse.unquote(urllib.parse.urlsplit(im["url"]).path.rsplit("/", 1)[-1])
        dl = dest / "dl" / im["name"] / fname
        if not dl.exists() or sha256(dl) != im["sha256"]:
            dl.parent.mkdir(parents=True, exist_ok=True)
            req = urllib.request.Request(im["url"], headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=600) as r, dl.open("wb") as f:
                while b := r.read(1 << 20):
                    f.write(b)
        got = sha256(dl)
        if got != im["sha256"]:
            print(f"{im['name']}: SHA-256 mismatch ({got})")
            bad += 1
            continue
        img = dest / "img" / im["name"]
        img.mkdir(parents=True, exist_ok=True)
        if im["scan"] and fname.lower().endswith(".zip"):
            target = img / Path(im["scan"]).name
            if not target.exists():
                with zipfile.ZipFile(dl) as z:
                    member = next(n for n in z.namelist() if n.replace("\\", "/").endswith(im["scan"]))
                    target.write_bytes(z.read(member))
        else:
            target = img / fname
            if not target.exists():
                target.write_bytes(dl.read_bytes())
        print(f"{im['name']}: {target}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
