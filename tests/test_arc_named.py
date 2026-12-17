"""Archives named but not opened: ACE, StuffIt, ALZ, EGG (ZPAQ opens since round 6)."""

from __future__ import annotations

import random
import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_named as an

FIX = Path(__file__).parent / "fixtures" / "arc" / "named"


def scan(tmp: Path, data: bytes, name="x.bin"):
    p = tmp / name
    p.write_bytes(data)
    return Extractor(tmp / "w").scan(p)


def ace_header(flags=0x9000, ver_extract=20, bad_crc=False) -> bytes:
    body = struct.pack("<BH", 0, flags) + b"**ACE**" + bytes([ver_extract, 20, 2, 0]) + bytes(12)
    crc = zlib.crc32(body) & 0xFFFF
    return struct.pack("<HH", crc ^ (1 if bad_crc else 0), len(body)) + body + bytes(64)


def test_zpaq_real_sample(tmp_path):
    tree = scan(tmp_path, (FIX / "acme.zpaq").read_bytes())
    root = tree.nodes[0]
    # opened since round 6 (codecs/zpaq.py, handlers/cod6_zpaq.py); test_cod6_zpaq.py holds the reference comparisons
    assert root.fmt == "zpaq" and root.meta["format_info"]["zpaq_level"] == 2
    got = {n.path.split("/", 1)[1]: n.size for n in tree.nodes if n.kind == "file" and "/" in n.path}
    assert got == {"tree/hello.txt": 12, "tree/sub/blob.bin": 7680}


def test_ace_header_crc_and_flags(tmp_path):
    tree = scan(tmp_path, ace_header())
    root = tree.nodes[0]
    assert root.fmt == "ace" and root.meta["format_info"]["ace_solid"] is True
    assert any("needs ACE 2.0" in w for w in root.meta["warnings"])
    sub = tmp_path / "bad"
    sub.mkdir()
    assert scan(sub, ace_header(bad_crc=True)).nodes[0].fmt != "ace"


def test_stuffit_classic_and_5(tmp_path):
    hdr = b"SIT!" + struct.pack(">HI", 3, 200) + b"rLau" + bytes([1]) + bytes(7) + bytes(178)
    assert scan(tmp_path, hdr).nodes[0].fmt == "stuffit"
    sub = tmp_path / "s5"
    sub.mkdir()
    five = b"StuffIt (c)1997-2002 Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n" + bytes(100)
    assert scan(sub, five).nodes[0].fmt == "stuffit"


def test_stuffit_wrong_length_rejected(tmp_path):
    hdr = b"SIT!" + struct.pack(">HI", 3, 99999) + b"rLau" + bytes([1]) + bytes(7) + bytes(178)
    assert scan(tmp_path, hdr).nodes[0].fmt != "stuffit"


def test_alz_and_egg(tmp_path):
    alz = b"ALZ\x01\x0a\x00\x00\x00BLZ\x01" + bytes(64)
    assert scan(tmp_path, alz).nodes[0].fmt == "alz"
    sub = tmp_path / "e"
    sub.mkdir()
    egg = b"EGGA" + struct.pack("<HII", 0x0100, 0x12345678, 0) + bytes(64)
    assert scan(sub, egg).nodes[0].fmt == "egg"


def test_random_data_with_the_magics_is_rejected(tmp_path):
    r = random.Random(9)
    junk = bytes(r.getrandbits(8) for _ in range(2000))
    cases = [b"SIT!" + junk, b"ALZ\x01" + junk, b"EGGA" + junk, junk[:7] + b"**ACE**" + junk]
    for i, blob in enumerate(cases):
        sub = tmp_path / f"r{i}"
        sub.mkdir()
        assert scan(sub, blob).nodes[0].fmt not in ("stuffit", "alz", "egg", "ace"), i
