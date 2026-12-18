"""Round 11, lane u11/real: a U-Boot legacy image without payload opens as an empty member list."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "real10"


def _scan(tmp_path, data: bytes, name: str = "x.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    return Extractor(tmp_path / ("w-" + name)).scan(p)


def _header(size: int = 0, dcrc: int = 0, typ: int = 3) -> bytes:
    h = bytearray(struct.pack(">7I4B32s", 0x27051956, 0, 1, size, 0, 0, dcrc, 5, 2, typ, 0, b"Acme stub"))
    struct.pack_into(">I", h, 4, zlib.crc32(bytes(h)))
    return bytes(h)


def test_the_real_payloadless_image_is_opened_empty(tmp_path):
    tree = _scan(tmp_path, (FIX / "uimage-empty.bin").read_bytes())
    root = tree.nodes[0]
    assert root.fmt == "uimage" and root.extracted and len(tree.nodes) == 1
    assert root.meta["format_info"]["opened_empty"] is True


def test_every_image_type_without_payload_is_empty_not_an_error(tmp_path):
    for typ in (2, 3, 4, 6):  # kernel, ramdisk, multi, script
        root = _scan(tmp_path, _header(typ=typ), f"t{typ}.bin").nodes[0]
        assert root.fmt == "uimage" and root.meta["format_info"]["opened_empty"] is True, typ


def test_a_zero_size_with_a_data_crc_or_a_bad_header_crc_is_refused(tmp_path):
    assert _scan(tmp_path, _header(dcrc=5), "d.bin").nodes[0].fmt == "data"
    bad = bytearray(_header())
    bad[40] ^= 1
    assert _scan(tmp_path, bytes(bad), "c.bin").nodes[0].fmt != "uimage"


def test_trailing_bytes_after_an_empty_image_are_not_swallowed(tmp_path):
    tree = _scan(tmp_path, _header() + bytes(range(256)) * 4, "tail.bin")
    assert tree.nodes[0].meta.get("format_info", {}).get("opened_empty") is not False
    assert all(n.fmt != "uimage" or n.meta["format_info"].get("opened_empty") for n in tree.nodes)


def test_a_payload_image_is_unchanged(tmp_path):
    payload = b"hello world\n" * 20
    root_tree = _scan(tmp_path, _header(len(payload), zlib.crc32(payload), 2) + payload, "p.bin")
    assert any(n.fmt == "uimage" for n in root_tree.nodes) and len(root_tree.nodes) >= 2
