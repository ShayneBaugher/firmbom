#!/usr/bin/env python3
"""Write a ``firmbom-packset/1`` manifest for a directory (or several) of built packs.

Usage (from the repository root):
    python tools/make_packset.py DIR [DIR ...] -o manifest.json [--exclude GLOB ...]

Every ``*.json``, ``*.kb`` and ``*.fp`` file in the directories that is a firmbom pack (known-file, fingerprint, code,
patch, OpenWrt-index or SDK pack) is listed with its size, sha256, kind and distribution; a known-file database pack
also with its row and package counts and build date. Other files are left out and named on stderr. The manifest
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

from firmbom.knowledge.packs import PackError, make_packset  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="write a firmbom-packset/1 manifest for a directory of packs")
    ap.add_argument("dirs", nargs="+", type=Path, help="directories holding the pack files")
    ap.add_argument("-o", "--output", required=True, type=Path, help="the manifest to write")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="pack file names to leave out (fnmatch pattern, repeatable), e.g. '*.history.json'")
    ap.add_argument("--sign-key", type=Path, metavar="PEM",
                    help="Ed25519 private key (PEM): writes MANIFEST.sig, which `kb pull --pubkey` verifies")
    a = ap.parse_args(argv)
    try:
        res = make_packset(a.dirs, a.output, a.exclude, a.sign_key)
    except (PackError, OSError, ValueError) as exc:
        print(f"make_packset: {exc}", file=sys.stderr)
        return 2
    for s in res["skipped"]:
        print(f"make_packset: left out {s['name']}: {s['reason']}", file=sys.stderr)
    print(f"wrote {a.output}: {res['packs']} pack(s)" + (", signed" if res["signed"] else ", unsigned"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
