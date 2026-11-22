"""7-Zip archives (fixtures made with p7zip from a small synthetic tree: tests/data/7z)."""

from __future__ import annotations

from pathlib import Path

import pytest

from firmbom.scan import scan

DATA = Path(__file__).parent / "data" / "7z"
BUSYBOX = b"\x7fELF" + bytes(range(256)) * 40 + b"BusyBox v1.36.1 (2024-01-01)\0" + b"\xe8\x10\x00\x00\x00" * 500


def _nodes(r) -> dict[str, object]:
    return {n.path.split(".7z/", 1)[1]: n for n in r.tree.nodes if ".7z/" in n.path}


@pytest.mark.parametrize("name", ["lzma2", "lzma", "copy", "bcj", "deflate", "bzip2", "delta"])
def test_7z_coders(tmp_path: Path, name: str):
    r = scan(DATA / f"{name}.7z", tmp_path / "w", isolate=False)
    nodes = _nodes(r)
    bb = nodes["usr/bin/busybox"]
    assert r.tree.blob_path(bb).read_bytes() == BUSYBOX
    assert nodes["usr/bin/sh"].kind == "symlink"
    assert nodes["etc/empty.conf"].kind == "file" and nodes["etc/empty.conf"].size == 0
    assert nodes["emptydir"].kind == "dir"
    comps = {(c.name, c.version) for c in r.components}
    assert ("sevenos", "7.1") in comps and ("busybox", "1.36.1") in comps


def test_7z_encrypted_members_are_listed_not_decoded(tmp_path: Path):
    r = scan(DATA / "enc.7z", tmp_path / "w", isolate=False)
    nodes = _nodes(r)
    assert nodes["usr/bin/busybox"].kind == "other"
    assert nodes["emptydir"].kind == "dir"


def test_7z_corrupt_header_is_not_claimed(tmp_path: Path):
    from firmbom.extract.handlers.sevenzip import SevenZip
    blob = bytearray((DATA / "lzma2.7z").read_bytes())
    blob[-3] ^= 0xFF  # next-header CRC no longer matches
    p = tmp_path / "bad.7z"
    p.write_bytes(bytes(blob))
    with open(p, "rb") as f:
        assert SevenZip().probe(f, 0, len(blob)) is None
