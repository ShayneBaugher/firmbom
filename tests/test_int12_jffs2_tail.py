"""A JFFS2 volume followed by padding and another container must not swallow it (round 12 integration)."""

from __future__ import annotations

import gzip
import shutil
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs_b

FIX = Path(__file__).parent / "fixtures" / "fs_b"
PAD = 5 << 20  # more than the 1 MiB gap that ends a volume


def _gunzip(src: Path, dst: Path) -> bytes:
    with gzip.open(src, "rb") as a, open(dst, "wb") as b:
        shutil.copyfileobj(a, b)
    return dst.read_bytes()


def _jffs2_bytes(tmp_path: Path) -> bytes:
    data = (FIX / "jffs2_le.img").read_bytes()
    # drop the fixture's own trailing erased space so the padding below is the only one
    return data.rstrip(b"\xff")


def test_probe_ends_volume_before_trailing_container(tmp_path):
    jffs2 = _jffs2_bytes(tmp_path)
    ubi = _gunzip(FIX / "ubi.img.gz", tmp_path / "ubi.img") if (FIX / "ubi.img.gz").exists() else (FIX / "ubi.img").read_bytes()
    pad = (-len(jffs2)) % 4
    blob = jffs2 + b"\x00" * pad
    end = len(blob)
    blob += b"\xff" * PAD + ubi
    h = fs_b.Jffs2()
    img = tmp_path / "both.bin"
    img.write_bytes(blob)
    with open(img, "rb") as f:
        m = h.probe(f, 0, len(blob))
    assert m is not None and m.length is not None and end <= m.length < end + 4096


def test_padding_only_tail_keeps_whole_file(tmp_path):
    jffs2 = _jffs2_bytes(tmp_path)
    blob = jffs2 + b"\x00" * ((-len(jffs2)) % 4) + b"\xff" * PAD
    img = tmp_path / "padded.bin"
    img.write_bytes(blob)
    with open(img, "rb") as f:
        m = fs_b.Jffs2().probe(f, 0, len(blob))
    assert m is not None and m.length is None


def test_scan_finds_both_volumes(tmp_path):
    jffs2 = _jffs2_bytes(tmp_path)
    ubi_path = FIX / "ubi.img"
    ubi = ubi_path.read_bytes() if ubi_path.exists() else _gunzip(FIX / "ubi.img.gz", tmp_path / "ubi.img")
    blob = jffs2 + b"\x00" * ((-len(jffs2)) % 4) + b"\xff" * PAD + ubi
    img = tmp_path / "both.bin"
    img.write_bytes(blob)
    tree = Extractor(tmp_path / "work").scan(img)
    rels = {n.rel.lstrip("/") for n in tree.nodes if n.kind == "file" and n.rel}
    assert "etc/hostname" in rels  # from the JFFS2 volume and the UBIFS one
    assert any(n.path.endswith(".ubivol") for n in tree.nodes), [n.path for n in tree.nodes]
