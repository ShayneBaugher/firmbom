"""LZMA-alone streams with a small dictionary (32 KiB) are carved out of a blob like the 64 KiB-multiple ones."""

from __future__ import annotations

import lzma
from pathlib import Path

from firmbom.extract.engine import Extractor


def _alone(data: bytes, dict_size: int) -> bytes:
    filt = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": 3, "lp": 0, "pb": 2}]
    return lzma.compress(data, format=lzma.FORMAT_ALONE, filters=filt)


def test_small_dictionary_lzma_is_carved(tmp_path: Path):
    payload = b"Linux version 5.4.1 (builder@host) #1 SMP\n" * 400
    z = _alone(payload, 1 << 15)
    assert z[:4] == b"\x5d\x00\x80\x00"
    img = tmp_path / "fw.bin"
    img.write_bytes(b"HDR!" * 16 + z + b"\xff" * 256)
    tree = Extractor(tmp_path / "w").scan(img)
    blobs = [Path(tree.blob_path(n)).read_bytes() for n in tree.nodes if n.kind == "file" and n.sha256 and n.parent == 1]
    assert any(b == payload for b in blobs), [n.path for n in tree.nodes]
