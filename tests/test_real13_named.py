"""Round 13, lane u13/real: RP2350 images, ESP-IDF NVS / otadata, blank fill and Nordic DFU packages."""

from __future__ import annotations

import io
import os
import struct
import zipfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import real13_named as n
from firmbom.extract.handlers import real13_nrfdfu as dfu

FX = Path(__file__).parent / "fixtures" / "real13"
CASES = [
    ("rp2350-head.bin", n.rp2350_header, "rp2350-image"),
    ("nvs-test.bin", n.nvs_header, "esp-nvs"),
    ("otadata.bin", n.otadata_header, "esp-otadata"),
    ("esp-partition-table.bin", n.ptable_header, "esp-ptable-file"),
    ("tzif-europe-london", n.tzif_header, "tzif"),
    ("tzif-right-europe-london", n.tzif_header, "tzif"),
    ("us.bmap", n.bkeymap_header, "kbd-bkeymap"),
]


def _run(header, data: bytes):
    return header(io.BytesIO(data), len(data))


def test_real_facts():
    r = _run(n.rp2350_header, (FX / "rp2350-head.bin").read_bytes())
    assert r["chip"] == "RP2350" and r["cpu"] == "ARM" and r["security"] == "secure" and r["blocks"] == 2
    v = _run(n.nvs_header, (FX / "nvs-test.bin").read_bytes())
    assert v == {"pages": 1, "blank_pages": 3, "entries": 6}
    o = _run(n.otadata_header, (FX / "otadata.bin").read_bytes())
    assert o["sector0"] == {"sequence": 1, "state": "undefined"}


@pytest.mark.parametrize("name,header,fmt", CASES)
def test_noise_and_truncation_do_not_match(name, header, fmt):
    data = (FX / name).read_bytes()
    assert _run(header, os.urandom(8192)) is None
    assert _run(header, b"") is None
    if name != "rp2350-head.bin":
        assert _run(header, data[:-1]) is None
        assert _run(header, data[: len(data) // 2 - 7]) is None
    else:
        assert _run(header, data[:0x2000]) is None  # the loop's second block is cut off


@pytest.mark.parametrize("name,header,fmt", CASES)
def test_bit_flips_never_raise(name, header, fmt):
    data = bytearray((FX / name).read_bytes())
    for i in list(range(0, min(len(data), 128))) + list(range(0, len(data), max(1, len(data) // 97))):
        d = bytearray(data)
        d[i] ^= 0xFF
        _run(header, bytes(d))


def test_rp2350_loop_must_close_and_block_must_agree():
    d = bytearray((FX / "rp2350-head.bin").read_bytes())
    d2 = bytearray(d)
    struct.pack_into("<i", d2, 0x27F8 + 12, 0x3000)  # the second block's link leaves the loop for the end of the data
    assert _run(n.rp2350_header, bytes(d2)) is None
    d3 = bytearray(d)
    d3[0x124 + 5] = 2  # the image-type item claims two words: the last item no longer matches
    assert _run(n.rp2350_header, bytes(d3)) is None
    d4 = bytearray(d)
    struct.pack_into("<I", d4, 0x124 + 12 + 4, 0)  # end marker wrong
    assert _run(n.rp2350_header, bytes(d4)) is None


def test_rp2350_single_block_loops_to_itself():
    blk = struct.pack("<I", n.BLOCK_START) + bytes([0x42, 1, 0x21, 0x10]) + bytes([0xFF, 1, 0, 0]) \
        + struct.pack("<iI", 0, n.BLOCK_END)
    assert _run(n.rp2350_header, bytes(256) + blk + bytes(64))["blocks"] == 1
    # outside the first 4 KiB it does not count
    assert _run(n.rp2350_header, bytes(8192) + blk + bytes(64)) is None


def test_nvs_checks_pages_entries_and_data():
    d = bytearray((FX / "nvs-test.bin").read_bytes())
    for pos in (4, 12, 28, 64 + 32 * 2 + 4, 64 + 32 * 3 + 2):  # sequence, unused bytes, header CRC, entry CRC, string data
        x = bytearray(d)
        x[pos] ^= 1
        assert _run(n.nvs_header, bytes(x)) is None, pos
    assert _run(n.nvs_header, bytes(d) + bytes(100)) is None  # not a whole number of pages
    assert _run(n.nvs_header, b"\xff" * 16384) is None  # an erased partition is blank fill, not NVS
    x = bytearray(d)
    x[4096] = 0  # a second page with an invalid header
    assert _run(n.nvs_header, bytes(x)) is None


def test_otadata_refuses_a_bad_crc_or_trailing_data():
    d = bytearray((FX / "otadata.bin").read_bytes())
    x = bytearray(d)
    x[0] = 2
    assert _run(n.otadata_header, bytes(x)) is None
    x = bytearray(d)
    x[100] = 0
    assert _run(n.otadata_header, bytes(x)) is None
    assert _run(n.otadata_header, b"\xff" * 8192) is None


def test_partition_table_md5_and_padding():
    d = (FX / "esp-partition-table.bin").read_bytes()
    r = _run(n.ptable_header, d)
    assert r["md5"] == "verified" and r["labels"][0] == "nvs" and r["partitions"] == 5
    assert _run(n.ptable_header, d + b"\xff" * 1024)["partitions"] == 5  # padded to 4 KiB
    assert _run(n.ptable_header, d + b"\xff" * 1000 + b"\x01" * 24) is None
    x = bytearray(d)
    x[2 + 32 * 2 + 4] ^= 0x10  # a size field changes: the MD5 entry no longer agrees
    assert _run(n.ptable_header, bytes(x)) is None
    # without an MD5 entry (older tools) erased flash after the entries is accepted
    end = r["partitions"] * 32
    assert _run(n.ptable_header, d[:end] + b"\xff" * (0xC00 - end))["md5"] == "absent"


def test_tzif_facts_and_inconsistent_headers():
    r = _run(n.tzif_header, (FX / "tzif-europe-london").read_bytes())
    assert r["version"] in ("2", "3", "4") and r["tz_string"].startswith("GMT0BST") and r["leap_seconds"] == 0
    right = _run(n.tzif_header, (FX / "tzif-right-europe-london").read_bytes())
    assert right["leap_seconds"] > 20
    d = bytearray((FX / "tzif-europe-london").read_bytes())
    for pos in (4, 8, 20, 36, 40):  # version, reserved, isutcnt, typecnt, charcnt
        x = bytearray(d)
        x[pos] ^= 0x01
        assert _run(n.tzif_header, bytes(x)) is None, pos
    x = bytearray(d)
    x[-1] = 0x20  # the footer is not closed by a newline
    assert _run(n.tzif_header, bytes(x)) is None


def test_bkeymap_facts_and_flag_checks():
    d = bytearray((FX / "us.bmap").read_bytes())
    assert _run(n.bkeymap_header, bytes(d))["keymaps"] == (len(d) - 263) // 256
    x = bytearray(d)
    x[10] = 2
    assert _run(n.bkeymap_header, bytes(x)) is None
    assert _run(n.bkeymap_header, bytes(d) + b"\0") is None


def test_blank_fill():
    assert _run(n.blank_header, b"\xff" * 4096) == {"fill": "0xff"}
    assert _run(n.blank_header, bytes(300)) == {"fill": "0x00"}
    assert _run(n.blank_header, b"\xff" * 4095 + b"\xfe") is None
    assert _run(n.blank_header, b"\xff" * 255) is None
    assert _run(n.blank_header, b"\x41" * 4096) is None


@pytest.mark.parametrize("name,header,fmt", CASES)
def test_engine_names_the_leaf_and_keeps_it_data(tmp_path, name, header, fmt):
    p = tmp_path / "leaf.bin"
    p.write_bytes((FX / name).read_bytes())
    t = Extractor(tmp_path / "w", isolate=False).scan(p)
    root = t.nodes[0]
    assert root.fmt in (None, "data") and root.meta["named_leaf"]["format"] == fmt and not root.extracted


def test_engine_names_blank_fill(tmp_path):
    p = tmp_path / "blank.bin"
    p.write_bytes(b"\xff" * 20480)
    root = Extractor(tmp_path / "w", isolate=False).scan(p).nodes[0]
    assert root.fmt in (None, "data") and root.meta["named_leaf"]["format"] == "blank-fill"


# --- Nordic DFU -------------------------------------------------------------------------------------------------------

def _package(tmp_path, mutate=None):
    src = zipfile.ZipFile(FX / "dfu-test.zip")
    members = {i.filename: src.read(i) for i in src.infolist()}
    if mutate:
        mutate(members)
    p = tmp_path / "pkg.zip"
    with zipfile.ZipFile(p, "w") as z:
        for k, v in members.items():
            z.writestr(k, v)
    return p


def _members(tree):
    return {nd.path.split("/", 1)[1] if "/" in nd.path else nd.path: nd for nd in tree.nodes[1:]}


def test_init_packet_layout():
    raw = zipfile.ZipFile(FX / "dfu-test.zip").read("app-small.dat")
    f = dfu.init_packet(raw)
    assert f["device_type"] == 0x52 and f["device_revision"] == 0xFFFF and f["application_version"] == 0x10203
    assert f["softdevice_req"] == [0xB6, 0xAB]
    assert dfu.init_packet(raw[:-1]) is None and dfu.init_packet(raw + b"\0\0") is None and dfu.init_packet(b"") is None


def test_dfu_package_joins_the_init_packet_to_its_firmware(tmp_path):
    t = Extractor(tmp_path / "w", isolate=False).scan(_package(tmp_path))
    nodes = {nd.path.rsplit("/", 1)[-1]: nd for nd in t.nodes}
    dat = nodes["app-small.dat"]
    assert dat.fmt in (None, "data")
    nl = dat.meta["named_leaf"]
    assert nl["format"] == "nordic-dfu-init" and nl["crc16_verified"] is True and nl["crc16_of"] == "app-small.bin"
    assert nodes["app-small.bin"].meta["nordic_dfu"]["init_packet"] == "app-small.dat"
    assert t.nodes[0].meta["format_info"]["archive_kind"] == "zip"


def test_dfu_package_with_a_changed_firmware_is_reported(tmp_path):
    def flip(members):
        b = bytearray(members["app-small.bin"])
        b[100] ^= 1
        members["app-small.bin"] = bytes(b)
    t = Extractor(tmp_path / "w", isolate=False).scan(_package(tmp_path, flip))
    nodes = {nd.path.rsplit("/", 1)[-1]: nd for nd in t.nodes}
    assert nodes["app-small.dat"].meta["named_leaf"]["crc16_verified"] is False
    assert any("does not match" in w for w in t.nodes[0].meta.get("warnings", []))


def test_a_zip_with_a_manifest_but_no_legacy_images_is_a_plain_zip(tmp_path):
    p = tmp_path / "plain.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("manifest.json", '{"manifest": {"application": {"bin_file": "a.bin"}}}')
        z.writestr("a.bin", b"x" * 100)
    h = dfu.NordicDfuZip()
    with open(p, "rb") as f:
        assert h.probe(f, 0, p.stat().st_size) is None
