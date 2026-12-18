"""Round 10, lane u10/real: named leaves (arm64 and RISC-V kernel images, wireless-regdb, an empty U-Boot image)."""

from __future__ import annotations

import io
import random
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import real10_named as rn
from firmbom.extract.registry import by_name

FIX = Path(__file__).parent / "fixtures" / "real10"


def _scan(tmp_path, data: bytes, name: str = "x.bin", isolate: bool = False):
    p = tmp_path / name
    p.write_bytes(data)
    return Extractor(tmp_path / ("w-" + name), isolate=isolate).scan(p)


def _named(tree):
    root = tree.nodes[0]
    return root, root.meta.get("named_leaf")


def _arm64(**kw) -> bytes:
    v = {"text_offset": 0, "image_size": 0x20000, "flags": 0xA, "r2": 0, "pe": 0, "magic": rn.ARM64_MAGIC}
    v.update(kw)
    head = (struct.pack("<II", 0xD503201F, 0x14000010) + struct.pack("<QQQQQQII", v["text_offset"], v["image_size"],
            v["flags"], v["r2"], 0, 0, v["magic"], v["pe"]))
    return head + bytes(range(256)) * 20


def _riscv(**kw) -> bytes:
    v = {"flags": 0, "version": 0x00020000, "res1": 0, "res2": 0, "pe": 0, "magic1": rn.RISCV_MAGIC1}
    v.update(kw)
    head = (struct.pack("<II", 0x00000013, 0x0000006F) + struct.pack("<QQQII", 0x200000, 0x30000, v["flags"],
            v["version"], v["res1"]) + struct.pack("<Q", v["res2"]) + v["magic1"] + rn.RISCV_MAGIC2
            + struct.pack("<I", v["pe"]))
    assert len(head) == 64
    return head + bytes(range(256)) * 20


def test_the_real_arm64_kernel_header_is_named_and_stays_data(tmp_path):
    # the first 8 KiB of the arm64 kernel of an OpenWrt 25.12.6 Raspberry Pi 4 image (kernel8.img), see README.md
    head = (FIX / "arm64-image-head.bin").read_bytes()
    root, named = _named(_scan(tmp_path, head))
    assert root.fmt == "data" and not root.extracted
    assert named["format"] == "arm64-image" and named["handler"] == "arm64-image"
    assert named["image_size"] == 13303808 and named["page_size"] == "4k" and named["text_offset"] == "0x0"
    assert named["big_endian"] is False and named["efi_stub"] is False


def test_the_real_regulatory_database_is_named(tmp_path):
    root, named = _named(_scan(tmp_path, (FIX / "regulatory.db").read_bytes()))
    assert root.fmt == "data" and named["format"] == "wireless-regdb"
    assert named["version"] == 20 and named["countries"] == 182 and named["first_countries"][:3] == ["00", "AD", "AE"]


def test_the_real_empty_uimage_is_opened_empty_since_round_11(tmp_path):
    # round 10 named it (uimage-empty, still the fallback); the uimage handler now opens a payload-less image
    root, named = _named(_scan(tmp_path, (FIX / "uimage-empty.bin").read_bytes()))
    assert root.fmt == "uimage" and root.extracted and named is None
    assert root.meta["format_info"]["opened_empty"] is True and root.meta["format_info"]["type"] == "ramdisk"


def test_a_riscv_image_header_is_named(tmp_path):
    root, named = _named(_scan(tmp_path, _riscv()))
    assert named["format"] == "riscv-image" and named["header_version"] == "2.0" and named["image_size"] == 0x30000


def test_the_named_result_is_the_same_in_the_isolated_worker(tmp_path):
    data = _arm64()
    a = _named(_scan(tmp_path, data, "a.bin"))[1]
    b = _named(_scan(tmp_path, data, "b.bin", isolate=True))[1]
    assert a == b and a["format"] == "arm64-image"


@pytest.mark.parametrize("name", ["arm64-image", "riscv-image", "wireless-regdb", "uimage-empty"])
def test_the_handlers_are_named_leaves_that_are_never_opened(name):
    h = by_name(name)
    assert h.named_leaf and not h.magics and not h.carvable
    with pytest.raises(rn.NotThisFormat):
        h.extract(None, 0, None, None, None)


@pytest.mark.parametrize("what,kw", [
    ("wrong magic", {"magic": 0x644D5242}),
    ("flags reserved bits", {"flags": 0x10}),
    ("reserved word set", {"r2": 1}),
    ("text offset unaligned", {"text_offset": 0x80010}),
    ("image size under the header", {"image_size": 32}),
    ("pe offset without PE", {"pe": 0x100}),
    ("pe offset beyond the file", {"pe": 1 << 30}),
])
def test_arm64_near_misses_stay_unnamed(tmp_path, what, kw):
    assert _named(_scan(tmp_path, _arm64(**kw)))[1] is None, what


def test_arm64_pe_offset_with_a_pe_signature_is_an_efi_stub(tmp_path):
    data = bytearray(_arm64(pe=0x100))
    data[0x100:0x104] = b"PE\0\0"
    named = _named(_scan(tmp_path, bytes(data)))[1]
    assert named["efi_stub"] is True


@pytest.mark.parametrize("what,kw", [
    ("flags reserved", {"flags": 2}),
    ("reserved u32", {"res1": 1}),
    ("reserved u64", {"res2": 1}),
    ("old magic wrong", {"magic1": b"RISCV\0\0\1"}),
    ("pe offset without PE", {"pe": 0x100}),
])
def test_riscv_near_misses_stay_unnamed(tmp_path, what, kw):
    assert _named(_scan(tmp_path, _riscv(**kw)))[1] is None, what


def test_a_short_kernel_header_is_not_named(tmp_path):
    assert _named(_scan(tmp_path, _arm64()[:200]))[1] is None


def test_regdb_near_misses_stay_unnamed(tmp_path):
    good = (FIX / "regulatory.db").read_bytes()
    assert _named(_scan(tmp_path, good[:4] + struct.pack(">I", 19) + good[8:], "v19.db"))[1] is None
    assert _named(_scan(tmp_path, good[:100], "cut.db"))[1] is None
    bad = bytearray(good)
    bad[10:12] = b"\xff\xff"  # a pointer far outside the file
    assert _named(_scan(tmp_path, bytes(bad), "ptr.db"))[1] is None
    bad = bytearray(good)
    bad[10:12] = b"\x00\x01"  # a pointer into the country list itself
    assert _named(_scan(tmp_path, bytes(bad), "low.db"))[1] is None


def test_empty_uimage_needs_a_matching_header_crc_and_no_payload(tmp_path):
    good = (FIX / "uimage-empty.bin").read_bytes()
    bad = bytearray(good)
    bad[40] ^= 1  # the name changes, the header CRC no longer agrees
    assert _named(_scan(tmp_path, bytes(bad), "crc.bin"))[1] is None
    bad = bytearray(good)
    bad[12:16] = struct.pack(">I", 5)  # a data size without data (and a wrong CRC)
    assert _named(_scan(tmp_path, bytes(bad), "size.bin"))[1] is None
    assert _named(_scan(tmp_path, good + b"\0" * 8, "long.bin"))[1] is None


def test_noise_and_compressed_data_never_name_a_leaf(tmp_path):
    rnd = random.Random(11)
    for _ in range(200):
        blob = rnd.randbytes(8192)
        for fn in (rn.arm64_header, rn.riscv_header, rn.regdb_header, rn.empty_uimage):
            assert fn(io.BytesIO(blob), len(blob)) is None
    z = zlib.compress(rnd.randbytes(3000) * 4)
    assert _named(_scan(tmp_path, z))[1] is None


def test_headers_are_only_read_at_offset_zero():
    data = b"\0" * 64 + _arm64()
    for name in ("arm64-image", "riscv-image", "wireless-regdb", "uimage-empty"):
        assert by_name(name).probe(io.BytesIO(data), 64, len(data)) is None
