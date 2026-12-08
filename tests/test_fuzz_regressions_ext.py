"""Regression for the ext defect the fuzzer found (199278b4): a directory inode that declares a huge size was read
whole into memory (a hang and 1.7 GB on a 2 MiB input). The fixture is the small ext2 image of test_fs_a with the
root directory's i_size patched to almost 4 GiB; its blocks beyond the first are holes."""

from __future__ import annotations

import struct
import time
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "fs_a"


def _root_inode_offset(img: bytes) -> int:
    sb = 1024
    first_data_block = struct.unpack_from("<I", img, sb + 20)[0]
    block_size = 1024 << struct.unpack_from("<I", img, sb + 24)[0]
    inode_size = struct.unpack_from("<H", img, sb + 88)[0] if struct.unpack_from("<I", img, sb + 76)[0] else 128
    gdt = (first_data_block + 1) * block_size
    inode_table = struct.unpack_from("<I", img, gdt + 8)[0]
    return inode_table * block_size + 1 * inode_size  # inode 2 is index 1


def test_ext_directory_declaring_4gib_is_refused_not_read(tmp_path):
    img = bytearray((FIX / "ext2.img").read_bytes())
    off = _root_inode_offset(bytes(img))
    mode = struct.unpack_from("<H", img, off)[0]
    assert mode & 0xF000 == 0x4000, "offset must land on the root directory inode"
    struct.pack_into("<I", img, off + 4, 0xFFFFF000)
    bad = tmp_path / "ext2-huge-dir.img"
    bad.write_bytes(bytes(img))

    t0 = time.monotonic()
    tree = Extractor(tmp_path / "w").scan(bad)
    assert time.monotonic() - t0 < 60
    files = {n.rel.lstrip("/") for n in tree.nodes if n.root is not None and n.rel is not None}
    assert "hello.txt" not in files  # the root listing was refused, not half-read
    warnings = tree.nodes[0].meta.get("warnings", [])
    assert any("directory inode 2 claims 4294963200 bytes" in w for w in warnings), warnings
    assert not tree.stats.limits_hit  # refused by the size check, not stopped by a memory or time budget
