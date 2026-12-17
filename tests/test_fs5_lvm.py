"""LVM2 logical volumes opened as members: handlers/fs5_lvm.py, fs3_volumes.Lvm2. Fixtures: tests/fixtures/fs5/README.md.

The images were written by lvm2 2.03.16 on loop devices; the expected hashes are those of the logical volumes read
back through device-mapper (``dd`` of /dev/<vg>/<lv>) at build time."""

from __future__ import annotations

import hashlib
import lzma
import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs5_lvm
from firmbom.extract.handlers import fs3_volumes as V
from test_fs4_common import run_handler

FIX = Path(__file__).parent / "fixtures" / "fs5"
LV_HASH = {
    "root": "1c0cf2b4b68e0a17681e0b7164b5747fb34565b4eeca9398623ffe77f853c742",
    "data": "d4ca939aad9252c2509d7d031ae31dc420f6d8b08c767d115ca06d5cdcc82110",
    "tail": "ec9437911addc7adcdeeabeff0909c243e582b2757b8f889ce4dd8b71d062d1e",
}
SOLO_HASH = "ab6d4ebb2d28c89e547dd0be23cfcb2e515c50212286ceab7b89e816586dd8dd"


def _img(tmp_path: Path, name: str) -> Path:
    p = tmp_path / name.removesuffix(".xz")
    p.write_bytes(lzma.decompress((FIX / name).read_bytes()))
    return p


def _seq(n: int, limit: int) -> bytes:
    return "".join(f"{i}\n" for i in range(1, n + 1)).encode()[:limit]


def _by_path(tree) -> dict:
    return {n.path.split("/", 1)[1]: n for n in tree.nodes[1:]}


def test_linear_volumes_open_and_equal_the_device_mapper_view(tmp_path):
    tree = Extractor(tmp_path / "w").scan(_img(tmp_path, "lvm_linear.img.xz"))
    assert tree.nodes[0].fmt == "lvm2"
    n = _by_path(tree)
    for lv, sha in LV_HASH.items():
        assert n[f"vgacme/{lv}.img"].sha256 == sha  # data has two segments with another volume between them
    assert n["vgacme/data.img"].fmt == "ext4" and n["vgacme/tail.img"].fmt == "ext2"
    # files read through the opened volumes (big.bin crosses the boundary between the two segments)
    assert n["vgacme/data.img/big.bin"].sha256 == hashlib.sha256(_seq(400000, 1700000)).hexdigest()
    assert n["vgacme/root.img/blob.bin"].sha256 == hashlib.sha256(_seq(100000, 200000)).hexdigest()
    assert n["vgacme/root.img/etc/os-release"].size == 13
    assert not any("not assembled" in str(w) for w in tree.nodes[0].meta.get("warnings", []))


def test_volumes_on_other_physical_volumes_stay_named(tmp_path):
    # metadata area of 8 KiB written 126 times: the text has wrapped around the circular buffer
    tree = Extractor(tmp_path / "w1").scan(_img(tmp_path, "lvm_multi_pv1.img.xz"))
    n = _by_path(tree)
    assert n["vgwide/solo.img"].sha256 == SOLO_HASH and n["vgwide/solo.img/solo.txt"].size == 8
    assert n["vgwide/span"].kind == "other" and n["vgwide/base"].kind == "other"
    warns = " ".join(str(w) for w in tree.nodes[0].meta["warnings"])
    assert "'span'" in warns and "not in this file" in warns and "snapshot" in warns
    tree2 = Extractor(tmp_path / "w2").scan(_img(tmp_path, "lvm_multi_pv2.img.xz"))
    n2 = _by_path(tree2)
    assert n2["vgwide/base.img"].kind == "file" and n2["vgwide/base.img"].size == 1 << 20
    assert n2["vgwide/solo"].kind == "other"


def test_damaged_metadata_is_named_not_opened(tmp_path):
    data = bytearray(lzma.decompress((FIX / "lvm_linear.img.xz").read_bytes()))
    hdr = data.find(fs5_lvm.LVM_MDA_MAGIC)
    assert 0 < hdr < 1 << 20
    lo = struct.unpack_from("<Q", data, hdr + 36)[0]
    data[hdr - 4 + lo + 20] ^= 0x20  # one byte of the text
    p = tmp_path / "bad.img"
    p.write_bytes(bytes(data))
    tree = Extractor(tmp_path / "w").scan(p)
    assert tree.nodes[0].fmt == "lvm2"
    assert not any(n.path.endswith(".img") for n in tree.nodes[1:])
    warns = " ".join(str(w) for w in tree.nodes[0].meta["warnings"])
    assert "checksums do not match" in warns


THIN = """
contents = "Text Format Volume Group"
vg0 {
  id = "x"
  extent_size = 8192
  physical_volumes { pv0 { id = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG" pe_start = 2048 pe_count = 100 } }
  logical_volumes {
    pool { status = ["VISIBLE"] segment_count = 1
      segment1 { start_extent = 0 extent_count = 10 type = "thin-pool" } }
    plain { status = ["VISIBLE"] segment_count = 2
      segment1 { start_extent = 0 extent_count = 2 type = "striped" stripe_count = 1 stripes = ["pv0", 0] }
      segment2 { start_extent = 2 extent_count = 3 type = "striped" stripe_count = 1 stripes = ["pv0", 2] } }
    gap { status = ["VISIBLE"] segment_count = 2
      segment1 { start_extent = 0 extent_count = 2 type = "striped" stripe_count = 1 stripes = ["pv0", 0] }
      segment2 { start_extent = 3 extent_count = 1 type = "striped" stripe_count = 1 stripes = ["pv0", 3] } }
    outside { status = ["VISIBLE"] segment_count = 1
      segment1 { start_extent = 0 extent_count = 200 type = "striped" stripe_count = 1 stripes = ["pv0", 0] } }
    raid { status = ["VISIBLE"] segment_count = 1
      segment1 { start_extent = 0 extent_count = 2 type = "striped" stripe_count = 2 stripes = ["pv0", 0, "pv0", 4] } }
    hidden { status = ["READ"] segment_count = 1
      segment1 { start_extent = 0 extent_count = 2 type = "striped" stripe_count = 1 stripes = ["pv0", 6] } }
  }
}
"""


def test_segment_planning_opens_only_what_it_can_prove():
    vg_name, vg = fs5_lvm.volume_group(fs5_lvm.parse_text(THIN))
    assert vg_name == "vg0"
    lvs = {lv.name: lv for lv in fs5_lvm.plan_volumes(vg, "AAAAAABBBBCCCCDDDDEEEEFFFFGGGGGG", 1 << 30)}
    assert lvs["plain"].closed == "" and lvs["plain"].size == 5 * 8192 * 512
    assert lvs["plain"].segments == [(2048 * 512, 5 * 8192 * 512)]  # adjacent segments are one run
    assert "thin pool" in lvs["pool"].closed
    assert "tile" in lvs["gap"].closed
    assert "beyond" in lvs["outside"].closed
    assert "striped over 2" in lvs["raid"].closed
    assert lvs["hidden"].visible is False
    short = {lv.name: lv for lv in fs5_lvm.plan_volumes(vg, "AAAAAABBBBCCCCDDDDEEEEFFFFGGGGGG", 4 << 20)}
    assert "truncated" in short["plain"].closed


def test_grammar_rejects_malformed_and_hostile_text():
    for bad in ("a {", "a = [1, 2", "}", "a b", "a = = 1", "{" * 40, "a { " * 40 + "}" * 40, "a = " + "[" * 40 + "]" * 40):
        try:
            fs5_lvm.parse_text(bad)
        except fs5_lvm.Bad:
            continue
        raise AssertionError(f"accepted {bad[:20]!r}")
    assert fs5_lvm.parse_text('x = "a\\"b" # comment\ny = [1, "z", [2]]') == {"x": 'a"b', "y": [1, "z", [2]]}


def test_hostile_images_are_fast_and_never_raise(tmp_path):
    seed = lzma.decompress((FIX / "lvm_multi_pv1.img.xz").read_bytes())
    rng = random.Random(5)
    h = V.Lvm2()
    for _ in range(40):
        d = bytearray(seed[:1 << 20])
        for _ in range(12):
            d[rng.randrange(0, 12288)] = rng.randrange(256)
        run_handler(h, bytes(d), tmp_path)
    for cut in (600, 2048, 5000, 9000):
        run_handler(h, seed[:cut], tmp_path)
    assert run_handler(h, random.Random(1).randbytes(8192), tmp_path) is None
