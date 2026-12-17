"""LVM2 volume groups over several physical-volume files (handlers/fs6_lvmset.py). Fixtures: fixtures/fs6/README.md.

The engine does not call ``fs6_lvmset.join_entries`` yet (``Engine._sibling_entries`` lists its hooks and is outside the
lane's scope), so the tests add it to that method for their duration."""

from __future__ import annotations

import io
import lzma
import struct
import tarfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs6_lvmset

FIX = Path(__file__).parent / "fixtures" / "fs6"
# SHA-256 of `dd if=/dev/vgset/<lv>` read through device-mapper when the images were built
LV = {
    "span12": "a3d2b8b7a7930b473511ef424cd2d875df105d6628c08957f8ad457bd311cc04",
    "stripe12": "f7cb9bae014420ffbe6e0fbe418d02e315b6a35f30e7bd711668e0f2122c8fda",
    "only3": "1c712eeb879058097966fbba988372b1e91fe152b2cf7507d7a612b6e296b64c",
}


@pytest.fixture(autouse=True)
def hook(monkeypatch):
    orig = Extractor._sibling_entries

    def patched(self, node, entries):
        extra = orig(self, node, entries)
        new, warns = fs6_lvmset.join_entries(entries, self.tree.blob_path, self.store, self.limits.max_container_bytes)
        node.meta.setdefault("warnings", []).extend(f"lvm2 set: {w}" for w in warns)
        return extra + new

    monkeypatch.setattr(Extractor, "_sibling_entries", patched)


def _pv(i: int) -> bytes:
    return lzma.decompress((FIX / f"lvmset_pv{i}.img.xz").read_bytes())


def _tar(path: Path, files: dict[str, bytes]) -> Path:
    with tarfile.open(path, "w") as t:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return path


def _nodes(tree) -> dict:
    return {n.path.split("/", 1)[1]: n for n in tree.nodes[1:]}


def test_group_over_three_files_opens_spanning_and_striped_volumes(tmp_path):
    p = _tar(tmp_path / "disks.tar", {"d/pv1.img": _pv(1), "d/pv2.img": _pv(2), "d/pv3.img": _pv(3)})
    n = _nodes(Extractor(tmp_path / "w").scan(p))
    assert "d/vgset.lvmset" in n
    for lv, sha in LV.items():
        assert n[f"d/vgset.lvmset/vgset/{lv}.img"].sha256 == sha, lv
    span = n["d/vgset.lvmset/vgset/span12.img"]
    assert span.fmt == "ext2"
    # fill.bin (7.4 MB) runs past the end of the first file; tail.bin follows it
    assert n["d/vgset.lvmset/vgset/span12.img/fill.bin"].size == 7_400_000
    assert n["d/vgset.lvmset/vgset/span12.img/tail.bin"].size == 500_000
    assert n["d/vgset.lvmset/vgset/stripe12.img/rnd.bin"].size == 1_200_000
    assert n["d/vgset.lvmset/vgset/stripe12.img/name.txt"].size == len(b"volume stripe12\n")


def test_missing_physical_volume_names_the_volume_that_needs_it(tmp_path):
    p = _tar(tmp_path / "disks.tar", {"pv1.img": _pv(1), "pv2.img": _pv(2)})
    tree = Extractor(tmp_path / "w").scan(p)
    n = _nodes(tree)
    assert n["vgset.lvmset/vgset/span12.img"].sha256 == LV["span12"]
    assert n["vgset.lvmset/vgset/stripe12.img"].sha256 == LV["stripe12"]
    assert n["vgset.lvmset/vgset/only3"].kind == "other"
    warns = " ".join(str(w) for x in tree.nodes for w in x.meta.get("warnings", []))
    assert "not among the files of this set" in warns


def test_one_file_alone_is_not_joined(tmp_path):
    p = _tar(tmp_path / "disks.tar", {"pv1.img": _pv(1)})
    n = _nodes(Extractor(tmp_path / "w").scan(p))
    assert not any(k.endswith(".lvmset") for k in n)
    assert n["pv1.img/vgset/span12"].kind == "other"  # as before: named, not read


def test_two_copies_of_one_physical_volume_are_not_a_set(tmp_path):
    p = _tar(tmp_path / "disks.tar", {"a.img": _pv(1), "b.img": _pv(1)})
    n = _nodes(Extractor(tmp_path / "w").scan(p))
    assert not any(k.endswith(".lvmset") for k in n)


def test_envelope_hostile_input(tmp_path):
    h = fs6_lvmset.LvmSet()
    ok = b"FBLVMSET" + struct.pack("<II", 1, 1) + struct.pack("<Q", 10) + bytes(10)
    for blob in (ok, ok[:-1], b"FBLVMSET" + struct.pack("<II", 1, 0), b"FBLVMSET" + struct.pack("<II", 2, 1) + bytes(40),
                 b"FBLVMSET" + struct.pack("<II", 1, 1 << 30), b"FBLVMSET", b"FBLVMSET" + bytes(200)):
        p = tmp_path / "e.bin"
        p.write_bytes(blob)
        with open(p, "rb") as f:
            assert h.probe(f, 0, len(blob)) is None


def test_stripe_geometry_is_interleaved_by_chunk():
    seg = fs6_lvmset._Seg(8 * 64, [1000, 5000], 64)
    assert list(seg.runs()) == [(1000, 64), (5000, 64), (1064, 64), (5064, 64), (1128, 64), (5128, 64), (1192, 64),
                                (5192, 64)]
    ragged = fs6_lvmset._Seg(150, [0, 1000], 64)
    assert list(ragged.runs()) == [(0, 64), (1000, 64), (64, 22)]


def test_damaged_metadata_checksum_leaves_the_files_alone(tmp_path):
    a, b = bytearray(_pv(1)), _pv(2)
    # flip a byte of the metadata text (its CRC then fails)
    i = a.rindex(b"vgset {", 0, 1 << 20)  # the newest copy: the circular buffer keeps older ones before it
    a[i + 2] ^= 0x01
    p = _tar(tmp_path / "disks.tar", {"a.img": bytes(a), "b.img": b})
    n = _nodes(Extractor(tmp_path / "w").scan(p))
    assert not any(k.endswith(".lvmset") for k in n)


def test_truncated_files_name_their_volumes_without_reading_past_the_end(tmp_path):
    """lvmset_head.bin: the first 100 KiB of PV 1 and PV 2 (label and metadata only) in an envelope (also the fuzz seed)."""
    p = tmp_path / "head.lvmset"
    p.write_bytes((FIX / "lvmset_head.bin").read_bytes())
    tree = Extractor(tmp_path / "w").scan(p)
    n = _nodes(tree)
    assert tree.nodes[0].fmt == "lvm2-vg-set"
    assert n["vgset/span12"].kind == "other" and n["vgset/stripe12"].kind == "other"
    warns = " ".join(str(w) for w in tree.nodes[0].meta.get("warnings", []))
    assert "truncated" in warns
