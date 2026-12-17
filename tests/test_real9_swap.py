"""Round 9, u9/real: Linux swap areas (``swap``)."""

from __future__ import annotations

import gzip
import os
import struct
from pathlib import Path

from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "real9"


def _scan(tmp_path: Path, data: bytes, name: str = "swap.img"):
    p = tmp_path / name
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, r.tree.nodes[0]


def _fix(name: str) -> bytes:
    return gzip.decompress((FIX / name).read_bytes())


def test_4k_area_opens_empty_with_mkswap_fields(tmp_path: Path):
    r, root = _scan(tmp_path, _fix("swap4k.img.gz"))
    assert root.fmt == "swap" and root.extracted
    m = root.meta["format_info"]
    assert m["swap_page_size"] == 4096 and m["swap_pages"] == 256 and m["swap_label"] == "fbswap"
    assert m["swap_uuid"] == "11111111-2222-4333-8444-555555555555" and m["swap_byte_order"] == "little"
    assert not r.tree.stats.unextracted_containers


def test_64k_area_uses_its_own_page_size(tmp_path: Path):
    r, root = _scan(tmp_path, _fix("swap64k.img.gz"))
    info = root.meta["format_info"]
    assert root.fmt == "swap" and info["swap_page_size"] == 65536 and info["swap_pages"] == 32
    assert info["swap_label"] == "big64"


def test_big_endian_header(tmp_path: Path):
    d = bytearray(_fix("swap4k.img.gz"))
    d[1024:1036] = struct.pack(">III", 1, 255, 0)
    _, root = _scan(tmp_path, bytes(d))
    assert root.fmt == "swap" and root.meta["format_info"]["swap_byte_order"] == "big"


def test_truncated_area_is_not_swap(tmp_path: Path):
    _, root = _scan(tmp_path, _fix("swap4k.img.gz")[: 100 * 4096])
    assert root.fmt != "swap"


def test_wrong_version_and_absurd_fields_are_refused(tmp_path: Path):
    good = _fix("swap4k.img.gz")
    for words in ((2, 255, 0), (1, 0, 0), (1, 0xFFFFFFFF, 0), (1, 255, 5000)):
        d = bytearray(good)
        d[1024:1036] = struct.pack("<III", *words)
        _, root = _scan(tmp_path, bytes(d))
        assert root.fmt != "swap", words


def test_random_data_with_the_magic_text_is_refused(tmp_path: Path):
    d = bytearray(os.urandom(8192))
    d[4086:4096] = b"SWAPSPACE2"
    _, root = _scan(tmp_path, bytes(d))
    assert root.fmt != "swap"
