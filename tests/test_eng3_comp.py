"""uzip, LZFSE streams, QNX deflate and PAR2 (``handlers/eng3_comp.py``), checked against the unblob project's own test inputs and
their extracted outputs (fixtures/eng3/unblob/README.md), plus hostile variants."""

from __future__ import annotations

import io
import json
import random
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.registry import by_name

FIX = Path(__file__).parent / "fixtures" / "eng3" / "unblob"
EXPECTED = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))


def scan_bytes(tmp: Path, data: bytes, name: str = "in.bin", limits: Limits | None = None):
    src = tmp / "src"
    src.mkdir(parents=True, exist_ok=True)
    p = src / name
    p.write_bytes(data)
    return Extractor(tmp / "work", limits, isolate=False).scan(p)


def scan_fixture(tmp: Path, name: str):
    return Extractor(tmp / "work", isolate=False).scan(FIX / name)


def hashes(tree) -> set[str]:
    return {n.sha256 for n in tree.nodes if n.sha256}


def formats(tree) -> set[str]:
    return {n.fmt for n in tree.nodes if n.fmt}


OPENED = {
    "bvx-.lzfse": "lzfse", "bvx1.lzfse": "lzfse", "bvx2.lzfse": "lzfse", "bvxn.lzfse": "lzfse",
    "empty.lzfse": "lzfse", "qnx_lzo.deflated": "qnx-deflate", "qnx_ucl.deflated": "qnx-deflate",
}


@pytest.mark.parametrize("name", sorted(OPENED))
def test_matches_unblob_output(tmp_path, name):
    tree = scan_fixture(tmp_path, name)
    assert OPENED[name] in formats(tree), formats(tree)
    got = hashes(tree)
    for rel, sha in EXPECTED[name].items():
        assert sha in got, (name, rel)


@pytest.mark.parametrize("name,method", [("uzip_zlib.uzip", "zlib"), ("uzip_lzma.ulzma", "xz"), ("uzip_zstd.uzst", "zstd")])
def test_uzip_stored_blocks_match_unblob_and_holes_are_zeros(tmp_path, name, method):
    """unblob writes the stored blocks one after another; firmbom writes the disk image (holes are zero blocks), so the
    stored blocks of its image, in order, must be unblob's output."""
    import hashlib
    raw = (FIX / name).read_bytes()
    bs, count = struct.unpack_from(">II", raw, 128)
    toc = struct.unpack_from(f">{count + 1}Q", raw, 136)
    stored = [i for i in range(count) if toc[i] != toc[i + 1]]
    tree = scan_fixture(tmp_path, name)
    info = tree.nodes[0].meta["format_info"]["uzip"]
    assert info["method"] == method and info["blocks"] == count == 6400
    assert info["trailing_hole_blocks"] == count - 1 - stored[-1]
    image = next(n for n in tree.nodes if n.kind == "file" and n.parent == 0)
    assert image.size == (stored[-1] + 1) * bs
    with open(tree.blob_path(image), "rb") as f:
        parts = []
        for i in stored:
            f.seek(i * bs)
            parts.append(f.read(bs))
        f.seek(19 * bs)
        assert f.read(bs) == bytes(bs)  # block 19 is a hole
    assert hashlib.sha256(b"".join(parts)).hexdigest() == next(v for k, v in EXPECTED[name].items() if "_extract/" in k)


def test_uzip_interior_hole_is_zeros(tmp_path):
    bs, blocks = 512, [b"A" * 512, None, b"B" * 300]
    head = b"#!/bin/sh\n#V2.0 " + b"Format".ljust(112, b"\0") + struct.pack(">II", bs, len(blocks))
    toc0 = len(head) + 8 * (len(blocks) + 1)
    body, toc = b"", [toc0]
    for b in blocks:
        body += zlib.compress(b) if b is not None else b""
        toc.append(toc0 + len(body))
    data = head + struct.pack(f">{len(toc)}Q", *toc) + body
    tree = scan_bytes(tmp_path, data, "x.uzip")
    out = [n for n in tree.nodes if n.kind == "file" and n.parent == 0]
    assert out and out[0].size == 512 * 2 + 300
    import hashlib
    assert out[0].sha256 == hashlib.sha256(b"A" * 512 + bytes(512) + b"B" * 300).hexdigest()


def test_uzip_damaged_block_is_reported_not_guessed(tmp_path):
    data = bytearray((FIX / "uzip_zlib.uzip").read_bytes())
    toc = struct.unpack_from(">8Q", data, 136)
    data[toc[5] + 20] ^= 0xFF  # inside the sixth block
    tree = scan_bytes(tmp_path, bytes(data), "damaged.uzip")
    root = tree.nodes[0]
    assert root.fmt == "uzip"
    assert any("does not decode" in w for w in root.meta.get("warnings", []))


def test_lzfse_wrong_declared_size_is_not_opened(tmp_path):
    data = bytearray((FIX / "bvxn.lzfse").read_bytes())
    struct.pack_into("<I", data, 4, struct.unpack_from("<I", data, 4)[0] + 1)
    tree = scan_bytes(tmp_path, bytes(data))
    assert EXPECTED["bvxn.lzfse"]["bvxn.bin"] not in hashes(tree)


def test_qnx_wrong_block_size_is_not_opened(tmp_path):
    data = bytearray((FIX / "qnx_lzo.deflated").read_bytes())
    first = 16
    struct.pack_into("<H", data, first + 6, struct.unpack_from("<H", data, first + 6)[0] - 1)
    tree = scan_bytes(tmp_path, bytes(data))
    assert "qnx-deflate" not in formats(tree)


def test_lzo_decoder_known_streams():
    from firmbom.extract.handlers.eng3_comp import lzo1x_decompress
    assert lzo1x_decompress(bytes([17 + 5]) + b"hello" + bytes([0x11, 0, 0]), 100) == b"hello"
    with pytest.raises(ValueError):
        lzo1x_decompress(bytes([17 + 5]) + b"hello", 100)  # no end marker
    with pytest.raises(ValueError):
        lzo1x_decompress(bytes([17 + 5]) + b"hello" + bytes([0x11, 0, 0]), 3)  # output limit


def test_par2_lists_protected_files_and_checks_packets(tmp_path):
    tree = scan_fixture(tmp_path, "foo.erofs.img.vol00+01.par2")
    root = tree.nodes[0]
    assert root.fmt == "par2" and root.extracted
    info = root.meta["format_info"]["par2"]
    assert info["files"] == 1 and info["recovery_slices"] >= 1
    listing = [n for n in tree.nodes if n.path.endswith("files.txt")]
    assert listing and listing[0].size > 20
    data = bytearray((FIX / "foo.erofs.img.par2").read_bytes())
    data[200] ^= 0xFF
    bad = scan_bytes(tmp_path / "bad", bytes(data)).nodes[0]
    assert bad.meta.get("unextracted") or any("MD5" in w for w in bad.meta.get("warnings", []))


def test_truncations_are_not_opened(tmp_path):
    for name, fmt in (("uzip_zlib.uzip", "uzip"), ("bvx1.lzfse", "lzfse"), ("qnx_lzo.deflated", "qnx-deflate"),
                      ("foo.erofs.img.par2", "par2")):
        data = (FIX / name).read_bytes()
        for cut in (len(data) // 2, 100, 20):
            tree = scan_bytes(tmp_path / f"{name}-{cut}", data[:cut])
            assert fmt not in formats(tree) or tree.nodes[0].meta.get("warnings") or name.startswith("foo"), (name, cut)


def test_noise_never_matches():
    rnd = random.Random(5)
    magics = [b"#!/bin/sh\n#V2.0 ", b"#!/bin/sh\n#L3.0\n", b"bvx-", b"bvxn", b"bvx1", b"bvx2", b"iwlyfmbp", b"PAR2\x00PKT"]
    for n in range(200):
        blob = rnd.choice(magics) + bytes(rnd.randrange(256) for _ in range(rnd.choice([40, 400, 5000])))
        for name in ("uzip", "lzfse-stream", "qnx-deflate", "par2"):
            assert by_name(name).probe(io.BytesIO(blob), 0, len(blob)) is None, (name, n)
