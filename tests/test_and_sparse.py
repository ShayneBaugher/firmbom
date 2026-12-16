"""Android sparse images (and_sparse.py): chunk types, CRC32 chunks, split images.

The images come from AOSP libsparse tools (tests/fixtures/and/README.md): ``img2simg`` for the RAW and FILL variant,
the DONT_CARE variant rewritten from it, CRC32 chunks appended, and the two files ``simg2simg`` splits an image into.
``simg2img`` expanded every one of them to the same 56 KiB source image (SHA-256 below).
"""

from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor

FX = Path(__file__).parent / "fixtures" / "and"
SOURCE_SHA = "56a3b37de11a18de6b27835ab53a4879ba49901289a9ae3b296cab38c716f182"
SOURCE_SIZE = 14 * 4096


def _scan(tmp_path: Path, data: bytes, name: str = "system.img"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def _raw(tree) -> bytes:
    n = next(x for x in tree.nodes if x.path.endswith(".raw"))
    return tree.blob_path(n).read_bytes()


def _info(tree) -> dict:
    return tree.nodes[0].meta["format_info"]["sparse"]


def test_raw_and_fill_chunks_expand_to_the_source(tmp_path):
    tree = _scan(tmp_path, (FX / "sparse_fill.img").read_bytes())
    assert tree.nodes[0].fmt == "android-sparse"
    raw = _raw(tree)
    assert len(raw) == SOURCE_SIZE and hashlib.sha256(raw).hexdigest() == SOURCE_SHA
    info = _info(tree)
    assert info["block_size"] == 4096 and info["blocks"] == 14
    assert info["chunk_counts"] == {"raw": 2, "fill": 3, "dont_care": 0, "crc": 0}
    assert info["data_ranges"] == [["raw", 0, 2], ["fill", 2, 3], ["fill", 5, 4], ["raw", 9, 3], ["fill", 12, 2]]
    assert next(x for x in tree.nodes if x.path.endswith(".raw")).path == "system.img/system.raw"


def test_dont_care_chunk_expands_to_zeros(tmp_path):
    tree = _scan(tmp_path, (FX / "sparse_dontcare.img").read_bytes())
    assert hashlib.sha256(_raw(tree)).hexdigest() == SOURCE_SHA
    assert _info(tree)["chunk_counts"]["dont_care"] == 2  # both all-zero FILL chunks were rewritten


def test_crc32_chunk_is_checked(tmp_path):
    good = _scan(tmp_path / "g", (FX / "sparse_crc_ok.img").read_bytes())
    assert _info(good)["crc_verified"] is True and _info(good)["chunk_counts"]["crc"] == 1
    assert not good.nodes[0].meta.get("warnings")
    bad = _scan(tmp_path / "b", (FX / "sparse_crc_bad.img").read_bytes())
    assert _info(bad)["crc_verified"] is False
    assert any("CRC32" in w for w in bad.nodes[0].meta["warnings"])
    assert hashlib.sha256(_raw(bad)).hexdigest() == SOURCE_SHA  # the data itself is still expanded


def test_header_image_checksum_is_checked(tmp_path):
    data = bytearray((FX / "sparse_fill.img").read_bytes())
    struct.pack_into("<I", data, 24, 0x1234)  # a non-zero image_checksum that is wrong
    tree = _scan(tmp_path / "a", bytes(data))
    assert _info(tree)["image_checksum_ok"] is False
    struct.pack_into("<I", data, 24, 1025912966)  # the CRC32 of the source image
    tree = _scan(tmp_path / "b", bytes(data))
    assert _info(tree)["image_checksum_ok"] is True


def test_two_parts_of_a_split_image_land_at_their_offsets(tmp_path):
    a = _scan(tmp_path / "a", (FX / "sparse_split.0").read_bytes(), "system.img_sparsechunk.0")
    b = _scan(tmp_path / "b", (FX / "sparse_split.1").read_bytes(), "system.img_sparsechunk.1")
    ra, rb = _raw(a), _raw(b)
    assert len(ra) == len(rb) == SOURCE_SIZE
    assert bytes(x | y for x, y in zip(ra, rb)) == bytes(x | y for x, y in zip(ra, rb)) and \
        hashlib.sha256(bytes(x | y for x, y in zip(ra, rb))).hexdigest() == SOURCE_SHA
    assert _info(b)["chunk_counts"]["dont_care"] == 1
    assert a.nodes[0].meta["format_info"].get("sparse_starts_with_skip_blocks") is None
    assert b.nodes[0].meta["format_info"]["sparse_starts_with_skip_blocks"] == 10


def test_truncated_and_inconsistent_images_are_reported(tmp_path):
    data = (FX / "sparse_fill.img").read_bytes()
    tree = _scan(tmp_path / "t", data[:12000])  # the second chunk is cut off
    assert tree.nodes[0].fmt == "android-sparse"
    assert any("truncated" in w or "bad sparse chunk" in w for w in tree.nodes[0].meta["warnings"])
    bad = bytearray(data)
    struct.pack_into("<I", bad, 28 + 8, 1 << 30)  # first chunk: absurd block count
    tree = _scan(tmp_path / "c", bytes(bad))
    assert not any(n.path.endswith(".raw") for n in tree.nodes)  # nothing is expanded from an impossible chunk table


def test_absurd_declared_size_is_not_expanded(tmp_path):
    """A 60-byte file that claims 4 TiB of DONT_CARE blocks must not be written out."""
    blk = 4096
    hdr = struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, blk, 1 << 30, 3, 0)
    body = struct.pack("<HHII", 0xCAC1, 0, 1, 12 + blk) + b"A" * blk
    body += struct.pack("<HHII", 0xCAC3, 0, (1 << 30) - 2, 12)
    body += struct.pack("<HHII", 0xCAC1, 0, 1, 12 + blk) + b"B" * blk
    tree = _scan(tmp_path, hdr + body)
    root = tree.nodes[0]
    assert root.fmt == "android-sparse"
    assert any("filler" in w or "budget" in w or "ratio" in w for w in root.meta.get("warnings", [])) or \
        root.meta.get("unextracted")
    assert sum(n.size for n in tree.nodes if n.kind == "file") < (1 << 30)


def test_random_bytes_behind_the_magic_are_not_sparse(tmp_path):
    blob = struct.pack("<I", 0xED26FF3A) + os.urandom(2000)
    assert _scan(tmp_path, blob).nodes[0].fmt != "android-sparse"
