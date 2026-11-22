"""Leaf formats that are data, not containers: never carved for embedded archives."""

from __future__ import annotations

import gzip
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.identify import leaf_format


def test_tflite_is_not_carved(tmp_path: Path):
    model = b"\x1c\x00\x00\x00TFL3" + bytes(56) + gzip.compress(b"weights" * 500) + bytes(8192)
    assert leaf_format(model[:4096]) == "tflite"
    src = tmp_path / "model.tflite"
    src.write_bytes(model)
    tree = Extractor(tmp_path / "w").scan(src)
    assert tree.nodes[0].fmt == "tflite" and not tree.kids(0) and not tree.nodes[0].meta.get("gap_bytes")