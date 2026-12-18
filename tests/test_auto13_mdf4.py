"""MDF 4 structure (auto13_mdf4): record counts per channel group from the data, compressed and split blocks, unsorted
groups, unfinalized files. Expected values come from asammdf 8.8 (fixtures/auto13/mdf/asammdf_readback.json)."""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto13" / "mdf"
REF = json.loads((FIX / "asammdf_readback.json").read_text())
sys.path.insert(0, str(FIX))
import gen_mdf  # noqa: E402


def scan(tmp_path: Path, data: bytes, name: str = "x.mf4"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def structure(t):
    node = next((n for n in t.nodes if n.path.endswith("/structure.txt")), None)
    return [ln.split("\t") for ln in t.blob_path(node).read_text().splitlines()[1:]] if node else []


@pytest.mark.parametrize("name", sorted(REF))
def test_records_per_group_equal_asammdf(tmp_path, name):
    t = scan(tmp_path, (FIX / name).read_bytes(), name)
    node = t.nodes[0]
    assert node.fmt == "mdf4"
    rows = structure(t)
    assert [int(r[7]) for r in rows] == [g["cycles"] for g in REF[name]["groups"]]
    assert [r[2] for r in rows] == [g["name"] for g in REF[name]["groups"]]
    info = node.meta["format_info"]
    assert info["mdf_records"] == sum(g["cycles"] for g in REF[name]["groups"])
    assert info["mdf_comment"] == "fixture file"
    assert info["mdf_history"][0].startswith("acmelog Acme 1.2 @ 2023-11-14T22:13:20.000Z")
    assert info["mdf_start"].startswith("2023-11-14T22:13:20.000Z")  # asammdf: 2023-11-14 23:13:20+01:00


def test_block_kinds_and_status(tmp_path):
    for name, kinds, status in (("plain.mf4", "DTx1", "verified"), ("split.mf4", "DTx", "verified"),
                                ("deflate.mf4", "DZx", "verified"), ("transposed.mf4", "DZtx", "verified"),
                                ("unfin_dt.mf4", "DTx1", "declared count stale")):
        t = scan(tmp_path / name, (FIX / name).read_bytes(), name)
        rows = structure(t)
        assert rows[0][9].startswith(kinds) and rows[0][8].startswith(status), (name, rows[0])
    t = scan(tmp_path / "u", (FIX / "unsorted.mf4").read_bytes(), "u.mf4")
    assert t.nodes[0].meta["format_info"]["mdf_unsorted_data_groups"] == 1
    assert all(r[4] == "1" for r in structure(t))
    t = scan(tmp_path / "f", (FIX / "unfin_dt.mf4").read_bytes(), "f.mf4")
    assert t.nodes[0].meta["format_info"]["mdf_unfinalized_updates"] == ["cg_counts", "last_dt_length"]


def test_fixtures_are_what_the_generator_writes():
    for name, kw in gen_mdf.VARIANTS.items():
        assert (FIX / name).read_bytes() == gen_mdf.build(**kw), name


def test_group_flags_are_listed(tmp_path):
    data = gen_mdf.build([10, 10, 10], cg_flags=(0x8, 0x2, 0))
    t = scan(tmp_path, data)
    info = t.nodes[0].meta["format_info"]
    assert info["mdf_remote_master_groups"] == 1 and info["mdf_bus_event_groups"] == 1
    assert [r[3] for r in structure(t)] == ["remote_master", "bus_event", "-"]


def test_deflate_block_that_lies_about_its_length_is_not_counted(tmp_path):
    data = bytearray(gen_mdf.build([300], mode="dz"))
    at = data.find(b"##DZ")
    struct.pack_into("<Q", data, at + 24 + 8, struct.unpack_from("<Q", data, at + 24 + 8)[0] + 5)  # original length + 5
    t = scan(tmp_path, bytes(data))
    assert t.nodes[0].fmt == "mdf4"
    assert structure(t)[0][7] == "" and structure(t)[0][8] == "not counted"
    assert any("does not agree" in w for w in t.nodes[0].meta["warnings"])


def test_absurd_declared_sizes_stay_bounded(tmp_path):
    data = bytearray(gen_mdf.build([300], mode="dz"))
    at = data.find(b"##DZ")
    struct.pack_into("<Q", data, at + 24 + 8, 1 << 40)  # original length 1 TiB
    struct.pack_into("<Q", data, at + 24 + 16, 1 << 40)  # zipped length 1 TiB
    t = scan(tmp_path / "a", bytes(data))
    assert t.nodes[0].fmt == "mdf4" and structure(t)[0][8] == "not counted"
    data = bytearray(gen_mdf.build([300]))
    cg = data.find(b"##CG")
    struct.pack_into("<I", data, cg + 24 + 8 * 6 + 24, 0xFFFFFFFF)  # data bytes: 4 GiB per record
    t = scan(tmp_path / "b", bytes(data))
    assert t.nodes[0].fmt == "mdf4"


def test_truncated_and_unknown_record_ids(tmp_path):
    data = gen_mdf.build([90, 40], unsorted=True)
    t = scan(tmp_path / "t", data[:-300])
    assert t.nodes[0].fmt == "mdf4"
    bad = bytearray(data)
    at = bad.rfind(b"##DT")
    bad[at + 24] = 9  # the first record's id belongs to no group
    t = scan(tmp_path / "r", bytes(bad))
    assert any("belongs to no channel group" in w for w in t.nodes[0].meta["warnings"])
    assert all(r[8] != "verified" for r in structure(t))


def test_lookalike_does_not_match(tmp_path):
    t = scan(tmp_path, b"MDF     4.10    " + b"\0" * 400)
    assert t.nodes[0].fmt != "mdf4"


def test_fuzz_findings_stay_fixed(tmp_path):
    # a ##DL block without links, and a transposed block whose record size is far larger than its data (both found by fuzzing)
    data = bytearray(gen_mdf.build([300], mode="dzt", split=64))
    dl = data.find(b"##DL")
    struct.pack_into("<Q", data, dl + 16, 0)  # no links at all
    t = scan(tmp_path / "a", bytes(data))
    assert t.nodes[0].fmt == "mdf4"
    data = bytearray(gen_mdf.build([300], mode="dzt"))
    dz = data.find(b"##DZ")
    struct.pack_into("<I", data, dz + 24 + 4, 0x7FFFFFFF)  # zip parameter
    t = scan(tmp_path / "b", bytes(data))
    assert t.nodes[0].fmt == "mdf4" and structure(t)[0][8] == "not counted"
