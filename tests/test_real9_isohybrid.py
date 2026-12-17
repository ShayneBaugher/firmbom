"""Round 9, u9/real: hybrid ISO 9660 images (``iso9660-hybrid``)."""

from __future__ import annotations

import gzip
import hashlib
from pathlib import Path

from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "real9"
PKG = "475591fde7877430fc7ea0fb8d3ed171bb72a704537507561003698ab6b730a8"


def _scan(tmp_path: Path, data: bytes, name: str = "disc.iso"):
    p = tmp_path / name
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}, r.tree.nodes[0]


def _iso() -> bytes:
    return gzip.decompress((FIX / "hybrid.iso.gz").read_bytes())


def test_hybrid_image_opens_as_the_iso_tree(tmp_path: Path):
    r, nodes, root = _scan(tmp_path, _iso())
    assert root.fmt == "iso9660" and root.extracted
    assert root.meta["format_info"]["hybrid_table"] == "gpt"
    assert nodes["apks/pkg.txt"].sha256 == PKG
    assert hashlib.sha256(b"hello\n").hexdigest() == nodes["boot/note.txt"].sha256
    assert "boot/efi.img" in nodes and nodes["boot/efi.img"].size == 1440 * 1024
    assert not r.tree.stats.unextracted_containers


def test_plain_iso_without_a_partition_table_is_not_claimed(tmp_path: Path):
    d = bytearray(_iso())
    d[:0x8000] = bytes(0x8000)
    _, _, root = _scan(tmp_path, bytes(d))
    assert root.fmt == "iso9660" and "hybrid_table" not in root.meta.get("format_info", {})


def test_large_appended_partition_keeps_the_partition_table(tmp_path: Path):
    _, _, root = _scan(tmp_path, _iso() + b"\xa5" * (2 << 20))
    assert root.fmt != "iso9660" and "hybrid_table" not in root.meta.get("format_info", {})


def test_cut_image_is_not_claimed(tmp_path: Path):
    _, _, root = _scan(tmp_path, _iso()[:600_000])
    assert "hybrid_table" not in root.meta.get("format_info", {})
