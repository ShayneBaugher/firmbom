"""Round-14 codec variants: every sample was written by its own producer (tar, cpio, ar, rpmbuild, dpkg-deb, zip, xz, lz4,
zstd, lzip, bzip2, pigz, compress, lzop; recipe in fixtures/cod14/README.md) and must open with the producer's content.
Also the two things this lane added: the empty ``.Z`` file and the zstd file cut inside its first block."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "cod14"
EXPECT = json.loads((FIX / "expect.json").read_text())
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def scan(tmp_path, path):
    return Extractor(tmp_path / "w").scan(path)


@pytest.mark.parametrize("name", sorted(n for n, w in EXPECT.items() if "stream" in w))
def test_stream_variant_content(tmp_path, name):
    tree = scan(tmp_path, FIX / name)
    assert EXPECT[name]["stream"] in {n.sha256 for n in tree.nodes if n.kind == "file" and n.id}


@pytest.mark.parametrize("name", sorted(n for n, w in EXPECT.items() if "arch" in w))
def test_archive_variant_members(tmp_path, name):
    tree = scan(tmp_path, FIX / name)
    for rel, want in EXPECT[name]["arch"].items():
        if want.startswith("symlink:"):
            assert any(n.kind == "symlink" and n.path.endswith("/" + rel) and n.link_target == want[8:] for n in tree.nodes), rel
        else:
            assert any(n.kind == "file" and n.path.endswith("/" + rel) and n.sha256 == want for n in tree.nodes), rel


def test_empty_compress_file_is_an_empty_member(tmp_path):
    tree = scan(tmp_path, FIX / "empty.Z")
    assert tree.nodes[0].fmt == "compress"
    kids = [n for n in tree.nodes if n.id and n.kind == "file"]
    assert [(k.size, k.sha256) for k in kids] == [(0, EMPTY)]


def test_compress_header_with_reserved_bits_is_not_an_empty_stream(tmp_path):
    p = tmp_path / "x.Z"
    p.write_bytes(b"\x1f\x9d\x7f")
    assert scan(tmp_path, p).nodes[0].fmt != "compress"


def test_zstd_cut_inside_first_block_is_named(tmp_path):
    tree = scan(tmp_path, FIX / "zstd-cut-first-block.zst")
    root = tree.nodes[0]
    assert root.fmt == "zstd-truncated"
    assert any("cut short inside its first block" in w for w in root.meta.get("warnings", []))
    assert [n.meta.get("type") for n in tree.nodes if n.kind == "other"] == ["zstd-truncated"]


def test_zstd_cut_never_crashes_and_whole_blocks_still_open(tmp_path):
    zstd = pytest.importorskip("zstandard")
    data = b"".join(b"row %d of the table\n" % i for i in range(60000))
    frame = zstd.ZstdCompressor(level=1, write_checksum=False).compress(data)
    assert len(frame) > 10000
    seen = set()
    for cut in (5, 12, 13, 40, 400, 5000, len(frame) // 2, len(frame) - 3):
        p = tmp_path / f"c{cut}.zst"
        p.write_bytes(frame[:cut])
        tree = scan(tmp_path / str(cut), p)
        seen.add(tree.nodes[0].fmt)
        assert tree.nodes[0].fmt != "zstd-truncated" or not [n for n in tree.nodes if n.kind == "file" and n.id]
    assert "zstd-truncated" in seen


@pytest.mark.parametrize("head", [struct.pack("<IBB", 0xFD2FB528, 0x08, 0), struct.pack("<IBBBBB", 0xFD2FB528, 0x00, 0, 0x07, 0, 0)])
def test_zstd_cut_needs_a_valid_frame_and_block_header(tmp_path, head):
    # reserved descriptor bit set / reserved block type 3: not a zstd frame
    p = tmp_path / "bad.zst"
    p.write_bytes(head + bytes(40))
    assert scan(tmp_path, p).nodes[0].fmt != "zstd-truncated"


def test_zstd_whole_file_is_not_called_truncated(tmp_path):
    tree = scan(tmp_path, FIX / "zstd-skip-concat.zst")
    assert tree.nodes[0].fmt != "zstd-truncated"
