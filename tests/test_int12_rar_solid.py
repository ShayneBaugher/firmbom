"""A solid RAR5 archive that starts with an empty file keeps the members behind it (round 12 integration).

The fixture was written by rar 7.00 (`rar a -s -m3`) with `-r` from an empty file, a 3-byte file, 20 KB of invented text and 30 KB of zeros."""

from __future__ import annotations

import hashlib
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "int12" / "solid_empty_first.rar"
SHA = {
    "words.txt": "b69ee3bf35f97dcaf2a3a65e71c0440449f5e10c7f31bfa69eaa62cbc87755e2",
    "zero.bin": "3755862355e2e7d0e0dc0f6b98a89978c0710890982862dd17975829e35be6b4",
    "sub/hello.txt": "98ea6e4f216f2fb4b69fff9b3a44842c38686ca685f3f55dc48c5d3fb1107be4",
}


def test_solid_archive_with_leading_empty_file(tmp_path):
    tree = Extractor(tmp_path / "work").scan(FIX)
    got = {}
    for n in tree.nodes:
        if n.kind == "file" and n.rel and n.rel.lstrip("/") in SHA:
            got[n.rel.lstrip("/")] = hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
    assert got == SHA, [(n.rel, n.kind) for n in tree.nodes]