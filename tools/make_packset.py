#!/usr/bin/env python3
"""Write a ``firmbom-packset/1`` manifest for a directory (or several) of built packs.

Usage (from the repository root):
    python tools/make_packset.py DIR [DIR ...] -o manifest.json [--exclude GLOB ...]

Every ``*.json`` file in the directories that is a firmbom pack (known-file, code, patch, OpenWrt-index or SDK pack)
is listed with its size, sha256, kind and distribution. Other files are left out and named on stderr. The manifest
depends only on the packs' names and bytes: the same packs give a byte-identical manifest. Paths in it are relative to
the manifest's own directory, so put the manifest where the packs can be reached by those paths (or serve the
directory over https and give the manifest its URL when pulling).

The manifest is read by ``firmbom kb pull MANIFEST``.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from firmbom.packs import PackError, make_packset  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="write a firmbom-packset/1 manifest for a directory of packs")
    ap.add_argument("dirs", nargs="+", type=Path, help="directories holding the pack files")
    ap.add_argument("-o", "--output", required=True, type=Path, help="the manifest to write")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="pack file names to leave out (fnmatch pattern, repeatable), e.g. '*.history.json'")
    a = ap.parse_args(argv)
    try:
        res = make_packset(a.dirs, a.output, a.exclude)
    except PackError as exc:
        print(f"make_packset: {exc}", file=sys.stderr)
        return 2
    for s in res["skipped"]:
        print(f"make_packset: left out {s['name']}: {s['reason']}", file=sys.stderr)
    print(f"wrote {a.output}: {res['packs']} pack(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
