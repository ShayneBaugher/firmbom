"""ReFS boot sector named, not read: handlers/fs4_refs.py. The boot sector is built from the documented offsets (no real
ReFS image was available): see docs/lanes/fs4.md."""

from __future__ import annotations

import random
import struct

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs4_refs
from test_fs4_common import run_handler


def _boot(sectors=2048, bps=512, spc=8, major=3, minor=4) -> bytes:
    b = bytearray(512)
    b[0:3] = b"\xeb\x76\x90"
    b[3:11] = b"ReFS\0\0\0\0"
    b[16:20] = b"FSRS"
    struct.pack_into("<HHH", b, 20, 0, 512, 0x1234)
    struct.pack_into("<QII", b, 32, sectors, bps, spc)
    b[48], b[49] = major, minor
    struct.pack_into("<Q", b, 56, 0x1122334455667788)
    return bytes(b)


def test_boot_sector_is_named_with_its_facts(tmp_path):
    p = tmp_path / "r.img"
    p.write_bytes(_boot() + bytes(2048 * 512 - 512))
    tree = Extractor(tmp_path / "w").scan(p)
    n = tree.nodes[0]
    assert n.fmt == "refs"
    assert [x.path for x in tree.nodes[1:]] == ["r.img/refs-volume"] and tree.nodes[1].kind == "other"
    assert any("ReFS 3.4" in w and "not read" in w for w in n.meta["warnings"])
    assert n.meta["format_info"]["refs"]["cluster_bytes"] == 4096


def test_implausible_boot_sectors_do_not_match(tmp_path):
    h = fs4_refs.Refs()
    assert run_handler(h, random.Random(2).randbytes(4096), tmp_path) is None
    assert run_handler(h, bytes(4096), tmp_path) is None
    for bad in (_boot(bps=520), _boot(spc=3), _boot(major=9), _boot(sectors=0), _boot(spc=0)):
        assert run_handler(h, bad, tmp_path) is None
    assert run_handler(h, _boot()[:60], tmp_path) is None