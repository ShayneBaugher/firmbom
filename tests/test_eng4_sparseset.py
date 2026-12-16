"""Sparse images cut into parts (``sparsechunk.N``) and Qualcomm packages (``rawprogram*.xml``) joined by the engine's
sibling-file hook (``eng4_sparseset.py``, ``eng4_rawprogram.py``). Parts are real ``simg2simg`` output (README in
``tests/fixtures/eng4``); ``simg2img`` read the three together to the source image checked below."""

from __future__ import annotations

import hashlib
import io
import os
import struct
import zipfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import eng4_sparseset as ss

FX = Path(__file__).parent / "fixtures" / "eng4"
SOURCE = (FX / "acme_source.img").read_bytes()
SHA = hashlib.sha256(SOURCE).hexdigest()
PARTS = [(FX / f"acme_sparsechunk.{i}").read_bytes() for i in range(3)]


def put(d: Path, files: dict[str, bytes]) -> None:
    d.mkdir(parents=True, exist_ok=True)
    for k, v in files.items():
        (d / k).write_bytes(v)


def scan(tmp: Path, target: Path):
    return Extractor(tmp / "w", isolate=False).scan(target)


def joined(tree, name: str):
    return [n for n in tree.nodes if n.kind == "file" and n.path.rsplit("/", 1)[-1] == name]


def test_pattern_and_joined_names():
    assert ss._sibling_pattern("system.img_sparsechunk.2") is not None
    assert ss._sibling_pattern("system.img") is None
    assert ss.joined_name("system.img_sparsechunk") == "system.raw"
    assert ss.joined_name("sparsechunk") == "sparsechunk.raw"
    assert ss.chunk_sets(["a_sparsechunk.10", "a_sparsechunk.2", "a_sparsechunk.0", "b.txt"]) == {
        "a_sparsechunk": ["a_sparsechunk.0", "a_sparsechunk.2", "a_sparsechunk.10"]}
    assert ss.contiguous(["x.sparsechunk.0", "x.sparsechunk.2"]) == "part 1 is missing"
    assert ss.contiguous(["x.sparsechunk.3"]) == "the set starts at part 3"
    assert ss.contiguous(["x.sparsechunk.1", "x.sparsechunk.2"]) is None


@pytest.mark.parametrize("which", [0, 1, 2])
def test_input_file_joins_the_parts_beside_it(tmp_path, which):
    d = tmp_path / "pkg"
    put(d, {f"system.img_sparsechunk.{i}": p for i, p in enumerate(PARTS)})
    tree = scan(tmp_path, d / f"system.img_sparsechunk.{which}")
    raw = joined(tree, "system.raw")
    assert len(raw) == 1 and raw[0].sha256 == SHA and raw[0].size == len(SOURCE)
    root = tree.nodes[0]
    assert root.fmt == "android-sparse" and root.extracted
    info = root.meta["format_info"]["sparse_set"]
    assert info["parts"] == [f"system.img_sparsechunk.{i}" for i in range(3)] and info["blocks"] == 39


def test_missing_part_is_named_and_the_part_is_expanded_alone(tmp_path):
    d = tmp_path / "pkg"
    put(d, {"system.img_sparsechunk.0": PARTS[0], "system.img_sparsechunk.2": PARTS[2]})
    tree = scan(tmp_path, d / "system.img_sparsechunk.0")
    assert not joined(tree, "system.raw")
    warnings = tree.nodes[0].meta["warnings"]
    assert any("part 1 is missing" in w and "expanded alone" in w for w in warnings)
    assert any(n.path.endswith(".raw") for n in tree.nodes)  # and_sparse still opened it


def test_lone_part_has_no_set(tmp_path):
    d = tmp_path / "pkg"
    put(d, {"sparsechunk.0": PARTS[0]})
    tree = scan(tmp_path, d / "sparsechunk.0")
    assert tree.nodes[0].fmt == "android-sparse" and tree.nodes[0].extracted
    assert tree.nodes[0].meta["format_info"]["sparse_set_missing"]


def test_parts_that_disagree_are_not_joined(tmp_path):
    other = bytearray(PARTS[1])
    struct.pack_into("<I", other, 16, struct.unpack_from("<I", other, 16)[0] + 1)  # total blocks + 1
    d = tmp_path / "pkg"
    put(d, {"s_sparsechunk.0": PARTS[0], "s_sparsechunk.1": bytes(other), "s_sparsechunk.2": PARTS[2]})
    tree = scan(tmp_path, d / "s_sparsechunk.0")
    assert not joined(tree, "s.raw")
    assert any("not joined" in w and "blocks" in w for w in tree.nodes[0].meta["warnings"])


def test_parts_with_overlapping_data_are_not_joined(tmp_path):
    d = tmp_path / "pkg"
    put(d, {"s_sparsechunk.0": PARTS[0], "s_sparsechunk.1": PARTS[0], "s_sparsechunk.2": PARTS[2]})
    tree = scan(tmp_path, d / "s_sparsechunk.0")
    assert not joined(tree, "s.raw")
    assert any("covers" in w for w in tree.nodes[0].meta["warnings"])


def test_truncated_part_is_not_joined(tmp_path):
    d = tmp_path / "pkg"
    put(d, {"s_sparsechunk.0": PARTS[0], "s_sparsechunk.1": PARTS[1][:20000], "s_sparsechunk.2": PARTS[2]})
    tree = scan(tmp_path, d / "s_sparsechunk.0")
    assert not joined(tree, "s.raw")
    assert any("not joined" in w for w in tree.nodes[0].meta["warnings"])


def test_siblings_are_only_regular_files_of_the_input_directory(tmp_path):
    d = tmp_path / "pkg"
    put(d, {"s_sparsechunk.0": PARTS[0], "s_sparsechunk.1": PARTS[1]})
    put(d / "sub", {"s_sparsechunk.2": PARTS[2]})
    put(tmp_path, {"s_sparsechunk.2": PARTS[2]})
    try:
        os.symlink(d / "sub" / "s_sparsechunk.2", d / "s_sparsechunk.2")
        linked = True
    except (OSError, NotImplementedError):
        linked = False
    names = Extractor._siblings(d / "s_sparsechunk.0", "s_sparsechunk.0", ss._sibling_pattern)
    assert names == ["s_sparsechunk.1"]  # not the one in sub/, not above, not the link
    del linked
    tree = scan(tmp_path, d / "s_sparsechunk.0")
    info = tree.nodes[0].meta["format_info"]["sparse_set"]
    assert info["parts"] == ["s_sparsechunk.0", "s_sparsechunk.1"]  # the part in sub/ and the link were not used
    assert info["blocks"] - info["blocks_written"] == 4  # and the shorter image says how much of the header's size is empty


def test_random_file_named_like_a_part_is_not_a_sparse_image(tmp_path):
    d = tmp_path / "pkg"
    put(d, {"sparsechunk.0": bytes(range(256)) * 20, "sparsechunk.1": PARTS[1]})
    tree = scan(tmp_path, d / "sparsechunk.0")
    assert tree.nodes[0].fmt != "android-sparse"


def test_zip_of_parts_joins_through_the_member_hook(tmp_path):
    zp = tmp_path / "factory.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        for i, p in enumerate(PARTS):
            z.writestr(f"images/system.img_sparsechunk.{i}", p)
        z.writestr("notes.txt", b"x" * 100)
    tree = scan(tmp_path, zp)
    raw = [n for n in joined(tree, "system.raw") if n.path.startswith("factory.zip/images/")]
    assert raw and raw[0].sha256 == SHA
    meta = next(n for n in tree.nodes if n.path == "factory.zip/images/system.raw").meta
    assert meta["split_kind"] == "sparse" and meta["named_by"] == "name"


def test_directory_scan_joins_parts(tmp_path):
    d = tmp_path / "pkg"
    put(d, {f"super.img_sparsechunk.{i}": p for i, p in enumerate(PARTS)})
    tree = Extractor(tmp_path / "w", isolate=False).scan_dir(d)
    raw = joined(tree, "super.raw")
    assert len(raw) == 1 and raw[0].sha256 == SHA


# ---------------------------------------------------------------------------------------- rawprogram
XML = """<?xml version="1.0" ?>
<data>
  <program SECTOR_SIZE_IN_BYTES="4096" file_sparse_ID="0" filename="gpt_main0.bin" label="PrimaryGPT" num_partition_sectors="6" physical_partition_number="0" sparse="false" start_sector="0"/>
  <program SECTOR_SIZE_IN_BYTES="4096" filename="system_1.img" label="system" num_partition_sectors="39" physical_partition_number="0" sparse="true" start_sector="100"/>
  <program SECTOR_SIZE_IN_BYTES="4096" filename="system_2.img" label="system" num_partition_sectors="39" physical_partition_number="0" sparse="true" start_sector="100"/>
  <program SECTOR_SIZE_IN_BYTES="4096" filename="system_3.img" label="system" num_partition_sectors="39" physical_partition_number="0" sparse="true" start_sector="100"/>
  <program SECTOR_SIZE_IN_BYTES="4096" filename="modem.img" label="modem" num_partition_sectors="8" physical_partition_number="0" sparse="false" start_sector="9000"/>
  <program SECTOR_SIZE_IN_BYTES="4096" filename="absent.img" label="tz" num_partition_sectors="8" physical_partition_number="0" sparse="false" start_sector="9100"/>
  <program SECTOR_SIZE_IN_BYTES="4096" filename="../outside.bin" label="x" num_partition_sectors="1" physical_partition_number="0" sparse="false" start_sector="1"/>
</data>
"""
PKG = {"rawprogram0.xml": XML.encode(), "system_1.img": PARTS[0], "system_2.img": PARTS[1], "system_3.img": PARTS[2],
       "gpt_main0.bin": bytes(range(256)) * 4, "modem.img": b"MODEM" * 100}


def test_rawprogram_input_opens_the_package_beside_it(tmp_path):
    d = tmp_path / "pkg"
    put(d, PKG)
    put(tmp_path, {"outside.bin": b"must not be read"})
    tree = scan(tmp_path, d / "rawprogram0.xml")
    root = tree.nodes[0]
    assert root.fmt == "qcom-flash-xml" and root.extracted
    names = sorted(n.path.rsplit("/", 1)[-1] for n in tree.kids(0))
    assert names == ["gpt_main0.bin", "modem.img", "programs.tsv", "system.raw"]
    assert joined(tree, "system.raw")[0].sha256 == SHA
    assert "system_1.img" not in names and "outside.bin" not in names
    info = root.meta["format_info"]
    assert info["qcom_flash_missing"] == ["absent.img"] and info["qcom_flash_programs"] == 7


def test_rawprogram_with_nothing_beside_it_is_the_plain_reader(tmp_path):
    d = tmp_path / "lone"
    put(d, {"rawprogram0.xml": XML.encode()})
    tree = scan(tmp_path, d / "rawprogram0.xml")
    names = sorted(n.path.rsplit("/", 1)[-1] for n in tree.kids(0))
    assert names == ["programs.tsv"]
    assert "system_1.img" in tree.nodes[0].meta["format_info"]["qcom_flash_missing"]


def test_rawprogram_in_a_directory_joins_its_sparse_label(tmp_path):
    d = tmp_path / "pkg"
    put(d, PKG)
    tree = Extractor(tmp_path / "w", isolate=False).scan_dir(d)
    raw = joined(tree, "system.raw")
    assert len(raw) == 1 and raw[0].sha256 == SHA
    assert raw[0].meta["named_by"] == "rawprogram"


def test_rawprogram_with_an_incompatible_part_keeps_the_parts(tmp_path):
    d = tmp_path / "pkg"
    put(d, {**PKG, "system_2.img": PARTS[0]})
    tree = scan(tmp_path, d / "rawprogram0.xml")
    assert not joined(tree, "system.raw")
    assert any("not joined" in w for w in tree.nodes[0].meta["warnings"])
    assert joined(tree, "system_2.img")


def test_damaged_parts_are_joined_or_refused_never_crash(tmp_path):
    """Seeded bit flips, cuts and random header words in one part of a three-part set: the join either gives an image of the
    header's size or no wrong-sized one, and raises nothing but JoinError."""
    import random
    rnd = random.Random(4)
    d = tmp_path / "p"
    d.mkdir()
    paths = [d / f"x_sparsechunk.{i}" for i in range(3)]
    joined_ok = refused = 0
    for _ in range(150):
        for path, data in zip(paths, PARTS):
            path.write_bytes(data)
        victim = rnd.randrange(3)
        data = bytearray(PARTS[victim])
        mode = rnd.randrange(3)
        if mode == 0:
            for _k in range(rnd.randrange(1, 6)):
                data[rnd.randrange(min(len(data), 120))] ^= 1 << rnd.randrange(8)  # header and chunk headers
        elif mode == 1:
            data = data[:rnd.randrange(1, len(data))]
        else:
            struct.pack_into("<I", data, rnd.choice([12, 16, 20, 24]), rnd.choice([0, 1, 0xFFFFFFFF, rnd.getrandbits(32)]))
        paths[victim].write_bytes(bytes(data))
        try:
            plan, parts, gen = ss.join_parts(paths)
            size = sum(len(piece) for piece in gen)
            assert size == plan.blocks * plan.blk <= plan.total_blocks * plan.blk
            joined_ok += 1
        except ss.JoinError:
            refused += 1
    assert joined_ok + refused == 150 and refused > 20
