"""LVM2 PV, Linux md v1.x member and BitLocker volumes named with header facts (handlers/fs3_volumes.py).

LVM2 and md images come from lvm2 2.03.16 and mdadm 4.3 on loop devices (host name set to "acmehost"); the BitLocker
volume is synthetic, laid out from the public libbde document (no BitLocker tool exists on the build host)."""

from __future__ import annotations

import lzma
import random
import struct
import time
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs3_volumes as V

FIX = Path(__file__).parent / "fixtures" / "fs3"


def _img(tmp_path, name) -> Path:
    p = tmp_path / name
    p.write_bytes(lzma.decompress((FIX / f"vol_{name}.xz").read_bytes()))
    return p


def _meta(tree, kind):
    return (tree.nodes[0].meta or {}).get("format_info", {}).get(kind) or {}


def test_lvm2_pv_names_group_and_logical_volumes(tmp_path):
    tree = Extractor(tmp_path / "w").scan(_img(tmp_path, "pv.img"))
    info = _meta(tree, "lvm2")
    assert tree.nodes[0].fmt == "lvm2"
    assert info["vg"] == "vgacme" and info["logical_volumes"] == ["root", "data"]
    assert info["device_bytes"] == 24 << 20 and info["data_start"] == 1 << 20
    # round 5: the logical volumes lie wholly on this PV, so they are members now (tests/test_fs5_lvm.py)
    assert {n.path.split("/", 1)[1] for n in tree.nodes[1:] if n.kind == "file"} >= {"vgacme/root.img", "vgacme/data.img"}


@pytest.mark.parametrize("name,number", [("m1.img", 0), ("m2.img", 1)])
def test_md_member_names_array(tmp_path, name, number):
    tree = Extractor(tmp_path / "w").scan(_img(tmp_path, name))
    info = _meta(tree, "mdraid")
    assert tree.nodes[0].fmt == "mdraid"
    assert info["level"] == "raid1" and info["raid_disks"] == 2 and info["version"] == "1.2"
    assert info["array"] == "acmehost:acme-md" and info["device_number"] == number
    assert info["data_offset"] == 1 << 20 and info["data_bytes"] == 7 << 20


def test_md_members_of_one_array_share_the_array_uuid(tmp_path):
    a = _meta(Extractor(tmp_path / "a").scan(_img(tmp_path, "m1.img")), "mdraid")
    b = _meta(Extractor(tmp_path / "b").scan(_img(tmp_path, "m2.img")), "mdraid")
    assert a["array_uuid"] == b["array_uuid"] and a["device_uuid"] != b["device_uuid"]


def test_lvm_and_md_checksums_are_enforced(tmp_path):
    pv = bytearray(_img(tmp_path, "pv.img").read_bytes())
    pv[512 + 40] ^= 1  # inside the label sector: its CRC no longer matches
    import io
    assert V.Lvm2().probe(io.BytesIO(bytes(pv)), 0, len(pv)) is None
    md = bytearray(_img(tmp_path, "m1.img").read_bytes())
    md[4096 + 100] ^= 1
    assert V.MdRaid().probe(io.BytesIO(bytes(md)), 0, len(md)) is None


def _bitlocker(total=2048):
    h = bytearray(512)
    h[0:3] = b"\xeb\x58\x90"
    h[3:11] = b"-FVE-FS-"
    struct.pack_into("<H", h, 11, 512)
    h[13] = 8
    struct.pack_into("<Q", h, 40, total)
    h[160:176] = bytes(range(16))
    struct.pack_into("<3Q", h, 176, 512 * 16, 512 * 24, 512 * 32)
    h[510:512] = b"\x55\xaa"
    img = bytearray(h) + bytes(512 * (total - 1))
    img[512 * 16:512 * 16 + 8] = b"-FVE-FS-"
    struct.pack_into("<H", img, 512 * 16 + 10, 2)
    return bytes(img)


def test_bitlocker_is_named_encrypted_with_header_facts(tmp_path):
    p = tmp_path / "bl.img"
    p.write_bytes(_bitlocker())
    tree = Extractor(tmp_path / "w").scan(p)
    info = _meta(tree, "bitlocker")
    assert tree.nodes[0].fmt == "bitlocker"
    assert info["sector_bytes"] == 512 and info["volume_bytes"] == 2048 * 512
    assert info["metadata_version"] == 2 and len(info["metadata_offsets"]) == 3
    assert any("recovery key" in str(w) for w in tree.nodes[0].meta.get("warnings", []))


def test_hostile_inputs_are_fast(tmp_path):
    rng = random.Random(8)
    seeds = [_bitlocker()[:8192], lzma.decompress((FIX / "vol_pv.img.xz").read_bytes())[:8192],
             lzma.decompress((FIX / "vol_m1.img.xz").read_bytes())[:8192]]
    t0 = time.monotonic()
    import io
    for s in seeds:
        for _ in range(60):
            d = bytearray(s)
            for _ in range(8):
                d[rng.randrange(len(d))] = rng.randrange(256)
            f = io.BytesIO(bytes(d))
            for H in (V.Lvm2, V.MdRaid, V.BitLocker):
                H().probe(f, 0, len(d))
        for cut in (0, 3, 100, 511, 700, 4100):
            for H in (V.Lvm2, V.MdRaid, V.BitLocker):
                H().probe(io.BytesIO(s[:cut]), 0, cut)
    assert time.monotonic() - t0 < 10
