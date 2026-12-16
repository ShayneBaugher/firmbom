"""WIM with LZMS: plain LZMS chunks and solid resources (ESD style), handlers/wim.py + handlers/fs4_lzms.py.
Fixtures: tests/fixtures/fs4/README.md. Images are written by wimlib-imagex; the expected tree is what wimlib extracts."""

from __future__ import annotations

import random
import struct
import time

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs4_lzms, wim
from test_fs4_common import FIX, entries, manifest, run_handler

NAMES = ["wim_lzms.wim", "wim_lzms_solid.wim"]


@pytest.mark.parametrize("name", NAMES)
def test_tree_matches_what_wimlib_extracts(tmp_path, name):
    p = tmp_path / "i.wim"
    p.write_bytes((FIX / name).read_bytes())
    tree = Extractor(tmp_path / "w").scan(p)
    assert tree.nodes[0].fmt == "wim"
    assert entries(tree) == manifest("wim_lzms.manifest")
    info = tree.nodes[0].meta["format_info"]["wim"]
    assert info["compression"] == "lzms"
    assert ("solid_resources" in info) == ("solid" in name)


def test_lzms_block_edge_cases():
    assert fs4_lzms.decompress(b"", 0) == b""
    for bad in (b"", b"\0", b"\0\0\0", b"\0\0\0\0\0"):
        with pytest.raises(fs4_lzms.LzmsError):
            fs4_lzms.decompress(bad, 10)


def test_corrupt_blocks_fail_fast_and_cleanly():
    """Flipped bytes inside the compressed chunks of a real image: either an error or wrong bytes, never a hang or a crash."""
    data = bytearray((FIX / "wim_lzms.wim").read_bytes())
    # the first resource after the header is a compressed chunk run: 208 is where the data starts
    rng = random.Random(4)
    t0 = time.time()
    for _ in range(40):
        d = bytearray(data[208:208 + 3000])
        for _ in range(rng.randrange(1, 6)):
            d[rng.randrange(len(d))] ^= 1 << rng.randrange(8)
        try:
            out = fs4_lzms.decompress(bytes(d[:len(d) & ~1]), rng.choice((2000, 40000, 3_000_000)))
            assert isinstance(out, bytes)
        except fs4_lzms.LzmsError:
            pass
    assert time.time() - t0 < 60


def test_damaged_solid_resource_header_is_refused_or_reported(tmp_path):
    good = (FIX / "wim_lzms_solid.wim").read_bytes()
    assert struct.unpack_from("<Q", good, 208)[0] > 1 << 16  # the solid resource header sits right after the file header
    for patch in (struct.pack("<Q", 1 << 41), struct.pack("<QI", 1 << 20, 1000), struct.pack("<QII", 1 << 20, 1 << 26, 9)):
        bad = bytearray(good)
        bad[208:208 + len(patch)] = patch
        ctx = run_handler(wim.Wim(), bytes(bad), tmp_path)
        assert ctx is not None and not ctx.entries  # nothing is invented from a header we cannot trust
    bad = bytearray(good)
    struct.pack_into("<I", bad, 224, 0xFFFFFFF0)  # first chunk "compressed size" past the end of the resource
    ctx = run_handler(wim.Wim(), bytes(bad), tmp_path)
    assert ctx is not None and (ctx.warnings or not ctx.entries)

def test_a_chunk_that_fails_is_decoded_once_not_once_per_stream(tmp_path):
    bad = bytearray((FIX / "wim_lzms_solid.wim").read_bytes())
    for i in range(400, 460):  # inside the solid chunk, early enough that most streams depend on it
        bad[i] ^= 0x5A
    t0 = time.time()
    ctx = run_handler(wim.Wim(), bytes(bad), tmp_path)
    assert time.time() - t0 < 30
    assert ctx is not None and (ctx.warnings or not ctx.entries)