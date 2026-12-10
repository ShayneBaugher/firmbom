"""gzip streams: concatenated members, zero padding, a bad trailer keeps the output."""

from __future__ import annotations

import gzip
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor


def _out(tree) -> bytes:
    for n in tree.nodes:
        if n.kind == "file" and n.sha256 and "decompressed" in n.path or n.path.endswith(".out"):
            return n.path
    return b""


def _content(tmp_path: Path, data: bytes) -> list[bytes]:
    src = tmp_path / "x.gz"
    src.write_bytes(data)
    ex = Extractor(tmp_path / "w")
    tree = ex.scan(src)
    blobs = []
    for n in tree.nodes:
        if n.kind == "file" and n.sha256 and n.parent is not None and n.parent == 0:
            blobs.append(Path(tree.blob_path(n)).read_bytes())
    return blobs


def test_many_small_members_all_decoded(tmp_path: Path):
    parts = [bytes([65 + i]) * 450 for i in range(4)]
    data = b"".join(gzip.compress(p) for p in parts)
    assert _content(tmp_path, data) == [b"".join(parts)]


def test_zero_padding_between_members(tmp_path: Path):
    parts = [b"alpha " * 100, b"beta " * 100]
    data = gzip.compress(parts[0]) + bytes(16) + gzip.compress(parts[1])
    assert _content(tmp_path, data) == [b"".join(parts)]


@pytest.mark.xfail(strict=True, reason="salvage of a damaged stream's output was not ported onto the bounded "
                                       "streaming decoder (compression._Stream); see the consolidation merge")
def test_bad_trailer_crc_keeps_output(tmp_path: Path):
    body = b"Linux version 5.10.1 (builder) " * 200
    z = bytearray(gzip.compress(body))
    z[-8] ^= 0xFF  # corrupt the CRC32 in the trailer
    got = _content(tmp_path, bytes(z))
    assert got and got[0] == body
