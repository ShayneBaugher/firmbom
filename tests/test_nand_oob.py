"""A UBI dump with OOB bytes after each page is stripped back to its data pages."""

from __future__ import annotations

import os
from pathlib import Path

from firmbom.extract.engine import Extractor

PAGE, OOB, PPB, BLOCKS = 2048, 64, 64, 6


def _ubi_like(with_oob: bool) -> tuple[bytes, bytes]:
    """(dump, data-only image): every block starts with an erase counter header, the rest is filler."""
    data = bytearray()
    dump = bytearray()
    for b in range(BLOCKS):
        for p in range(PPB):
            if p == 0:
                page = bytearray(b"UBI#\x01" + os.urandom(PAGE - 5))
            elif p == 1:
                page = bytearray(b"UBI!\x01" + os.urandom(PAGE - 5))  # the volume ID header
            else:
                page = bytearray(os.urandom(PAGE))
            data += page
            dump += page + (b"\xff" * OOB if with_oob else b"")
    return bytes(dump), bytes(data)


def test_oob_is_stripped(tmp_path: Path):
    dump, data = _ubi_like(True)
    img = tmp_path / "nand.bin"
    img.write_bytes(dump)
    tree = Extractor(tmp_path / "w").scan(img)
    got = [Path(tree.blob_path(n)).read_bytes() for n in tree.nodes if n.path.endswith("nand-data.ubi")]
    assert got == [data], [(n.path, n.fmt) for n in tree.nodes]


def test_plain_dump_is_left_alone(tmp_path: Path):
    _, data = _ubi_like(False)
    img = tmp_path / "plain.bin"
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    assert not any(n.path.endswith("nand-data.ubi") for n in tree.nodes)
