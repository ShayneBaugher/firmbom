"""Blind-decode hook (``salvage/blind.py``) and the magicless handlers in ``handlers/eng3_blind.py``: Brotli and LZ4
blocks found by decoding, with reference data made by the brotli and lz4 command line tools (fixtures/eng3/README.md)."""

from __future__ import annotations

import hashlib
import io
import os
import random
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.registry import by_name

brotli = pytest.importorskip("brotli")
lz4_block = pytest.importorskip("lz4.block")

FIX = Path(__file__).parent / "fixtures" / "eng3"
TAR = (FIX / "sample.tar").read_bytes()


def scan(tmp: Path, data: bytes, name: str = "in.bin", limits: Limits | None = None):
    src = tmp / "src"
    src.mkdir(parents=True, exist_ok=True)
    p = src / name
    p.write_bytes(data)
    ex = Extractor(tmp / "work", limits, isolate=False)
    return ex.scan(p), ex


def by_path(tree, suffix: str):
    return [n for n in tree.nodes if n.path.endswith(suffix)]


def conf_sha() -> str:
    import tarfile
    with tarfile.open(fileobj=io.BytesIO(TAR)) as t:
        return hashlib.sha256(t.extractfile("./etc/acme.conf").read()).hexdigest()


def assert_opened(tree, fmt: str):
    root = tree.nodes[0]
    assert root.fmt == fmt and root.extracted
    inner = [n for n in tree.nodes if n.fmt == "tar"]
    assert inner and inner[0].sha256 == hashlib.sha256(TAR).hexdigest()
    assert any(n.sha256 == conf_sha() for n in tree.nodes if n.kind == "file")


# ---------------------------------------------------------------------------------------------- brotli
def test_brotli_cli_stream_opens(tmp_path):
    tree, _ = scan(tmp_path, (FIX / "sample.tar.br.bin").read_bytes())
    assert_opened(tree, "brotli")


def test_brotli_in_python_library_all_qualities(tmp_path):
    for q in (1, 5, 11):
        tree, _ = scan(tmp_path / f"q{q}", brotli.compress(TAR, quality=q))
        assert_opened(tree, "brotli")


def test_brotli_with_fill_padding_after_the_stream(tmp_path):
    raw = (FIX / "sample.tar.br.bin").read_bytes()
    for pad in (b"\x00" * 300, b"\xff" * 900):
        tree, _ = scan(tmp_path / f"p{pad[0]}", raw + pad)
        assert_opened(tree, "brotli")
        assert tree.nodes[0].meta.get("fill_bytes") == len(pad) or tree.nodes[0].meta.get("gaps")


def test_brotli_cut_short_or_with_data_after_is_not_opened(tmp_path):
    raw = (FIX / "sample.tar.br.bin").read_bytes()
    for i, blob in enumerate((raw[:-9], raw[:1000], raw + os.urandom(64), raw[:100] + raw[200:])):
        tree, _ = scan(tmp_path / f"c{i}", blob)
        assert tree.nodes[0].fmt != "brotli"
        assert not any(n.fmt == "tar" for n in tree.nodes)


def test_br_name_inside_a_file_system_is_decoded(tmp_path):
    import tarfile
    page = b"<html>" + b"acme status page line\n" * 400 + b"</html>"
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w") as t:
        for name, data in (("etc/os-release", b"ID=acme\n"), ("usr/bin/tool", b"\x7fELF" + bytes(64)),
                           ("lib/libx.so", bytes(100)), ("www/index.html.br", brotli.compress(page)),
                           ("www/unnamed.bin", brotli.compress(page))):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    tree, _ = scan(tmp_path, bio.getvalue(), "rootfs.tar")
    named = by_path(tree, "www/index.html.br")
    assert named and named[0].fmt == "brotli"  # the name lets it be tried inside a file system
    assert any(n.sha256 == hashlib.sha256(page).hexdigest() for n in tree.nodes if n.kind == "file")
    other = by_path(tree, "www/unnamed.bin")
    assert other and other[0].fmt != "brotli"  # no name, not firmware level: left alone


def test_brotli_bomb_is_capped_and_not_opened(tmp_path):
    small = Limits(max_total_bytes=48 << 20, max_container_bytes=32 << 20, ratio_floor_bytes=8 << 20)
    bomb = brotli.compress(bytes(150 << 20), quality=1)
    tree, _ = scan(tmp_path, bomb, limits=small)
    assert sum(n.size or 0 for n in tree.nodes if n.parent is not None) <= 48 << 20


# ---------------------------------------------------------------------------------------------- lz4 block
def test_lz4_cli_block_opens_bare(tmp_path):
    tree, _ = scan(tmp_path, (FIX / "sample.tar.lz4block").read_bytes())
    assert_opened(tree, "lz4-block")
    assert tree.nodes[0].meta["format_info"]["framing"] == "bare"


def test_lz4_size_prefix_and_trailer_framings(tmp_path):
    block = lz4_block.compress(TAR, store_size=False)
    cases = {
        "size-prefix-le": struct.pack("<I", len(TAR)) + block,
        "size-prefix-be": struct.pack(">I", len(TAR)) + block,
        "trailer-crc32-le": block + struct.pack("<I", zlib.crc32(TAR)),
        "trailer-crc32-be": block + struct.pack(">I", zlib.crc32(TAR)),
        "trailer-adler32-le": block + struct.pack("<I", zlib.adler32(TAR)),
    }
    for want, blob in cases.items():
        tree, _ = scan(tmp_path / want, blob)
        assert_opened(tree, "lz4-block")
        assert tree.nodes[0].meta["format_info"]["framing"] == want


def test_lz4_wrong_prefix_or_trailer_is_not_opened(tmp_path):
    block = lz4_block.compress(TAR, store_size=False)
    for i, blob in enumerate((struct.pack("<I", len(TAR) + 1) + block,
                              block[:-3] + b"\x01\x02\x03" + struct.pack("<I", zlib.crc32(TAR) ^ 1))):
        tree, _ = scan(tmp_path / f"w{i}", blob)
        assert tree.nodes[0].fmt != "lz4-block"


# ---------------------------------------------------------------------------------------------- noise
def test_noise_and_structured_data_never_match(tmp_path):
    rnd = random.Random(7)
    handlers = [by_name("brotli-raw"), by_name("lz4-block")]
    for n in range(300):
        size = rnd.choice([32, 64, 100, 512, 1000, 4096, 9000])
        blob = bytes(rnd.randrange(256) for _ in range(size))
        for h in handlers:
            assert h.probe(io.BytesIO(blob), 0, len(blob)) is None, (h.name, n, size)
    text = b"".join(b"key%d=value%d\n" % (i, i * 3) for i in range(2000))
    for blob in (text, zlib.compress(text), bytes(range(256)) * 40, b"\x00" * 5000):
        for h in handlers:
            assert h.probe(io.BytesIO(blob), 0, len(blob)) is None


def test_known_formats_are_not_offered_to_blind_handlers(tmp_path):
    import gzip
    tree, _ = scan(tmp_path, gzip.compress(TAR))
    assert tree.nodes[0].fmt == "gzip"
