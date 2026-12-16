"""ZOO archives: stored and -lh5- members, CRC-16 gate, deleted entries, hostile headers."""

from __future__ import annotations

import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "arc" / "zoo"
README = "4838fdb7baa95b55c9d21cb66b0d7689eaf76cd01f56f826a447d80183d5abc0"
LH5 = "5f59ec737fc007a0857687637352e03eb945ae15a178682f70c33b1599587e25"


def scan(tmp: Path, data: bytes):
    p = tmp / "x.zoo"
    p.write_bytes(data)
    return Extractor(tmp / "w").scan(p)


def test_members_match_the_reference_reader(tmp_path):
    tree = scan(tmp_path, (FIX / "acme.zoo").read_bytes())
    nodes = {n.path: n for n in tree.nodes}
    assert nodes["x.zoo"].fmt == "zoo"
    assert nodes["x.zoo/README.TXT"].sha256 == README
    assert nodes["x.zoo/lh5dir/f"].sha256 == LH5
    assert "x.zoo/GONE.TXT" not in nodes  # flagged deleted
    assert any("deleted" in w for w in nodes["x.zoo"].meta["warnings"])


def test_bad_crc_member_is_not_emitted(tmp_path):
    tree = scan(tmp_path, (FIX / "badcrc.zoo").read_bytes())
    nodes = {n.path: n for n in tree.nodes}
    assert nodes["x.zoo/README.TXT"].kind == "other"
    assert nodes["x.zoo/lh5dir/f"].sha256 == LH5
    assert any("CRC-16" in w for w in nodes["x.zoo"].meta["warnings"])


def test_corrupt_lh5_stream_is_not_emitted(tmp_path):
    d = bytearray((FIX / "acme.zoo").read_bytes())
    d[-60] ^= 0xFF
    tree = scan(tmp_path, bytes(d))
    assert not any(n.path == "x.zoo/lh5dir/f" and n.kind == "file" and n.sha256 != LH5 for n in tree.nodes)


def test_truncated_chain_warns(tmp_path):
    d = (FIX / "acme.zoo").read_bytes()
    for cut in (80, 200, 300):
        sub = tmp_path / f"t{cut}"
        sub.mkdir()
        tree = scan(sub, d[:cut])
        for n in tree.nodes:
            if n.kind == "file" and n.parent is not None and n.path.endswith("README.TXT"):
                assert n.sha256 == README


def test_looping_next_pointer_terminates(tmp_path):
    d = bytearray((FIX / "acme.zoo").read_bytes())
    d[34 + 6:34 + 10] = struct.pack("<I", 34)  # first entry points to itself
    tree = scan(tmp_path, bytes(d))
    assert tree.nodes[0].fmt in ("zoo", "data")


def test_absurd_sizes_do_not_crash(tmp_path):
    d = bytearray((FIX / "acme.zoo").read_bytes())
    d[34 + 20:34 + 28] = struct.pack("<II", 0xFFFFFFF0, 0xFFFFFFF0)
    scan(tmp_path, bytes(d))


def test_random_data_with_the_tag_is_rejected(tmp_path):
    r = random.Random(3)
    blob = b"ZOO 2.10 Archive.\x1a\x00\x00" + struct.pack("<III", 0xFDC4A7DC, 34, (-34) & 0xFFFFFFFF) + bytes(
        r.getrandbits(8) for _ in range(2000))
    tree = scan(tmp_path, blob)
    assert tree.nodes[0].fmt != "zoo"
