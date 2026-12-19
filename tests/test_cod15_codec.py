"""Round-15 codec gaps (recipes in fixtures/cod15/README.md; every sample was written by its own producer)."""

from __future__ import annotations

import json
import lzma
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.cod15_xzchain import DeltaDecoder

FIX = Path(__file__).parent / "fixtures" / "cod15"
EXPECT = json.loads((FIX / "expect.json").read_text())


def scan(tmp_path, path):
    return Extractor(tmp_path / "w").scan(path)


@pytest.mark.parametrize("name", sorted(n for n, w in EXPECT.items() if "stream" in w))
def test_stream_variant_content(tmp_path, name):
    tree = scan(tmp_path, FIX / name)
    assert EXPECT[name]["stream"] in {n.sha256 for n in tree.nodes if n.kind == "file" and n.id}


@pytest.mark.parametrize("dist", [1, 2, 3, 7, 256])
def test_delta_decoder_matches_liblzma_in_any_chunking(dist):
    data = random.Random(dist).randbytes(5000)
    enc = lzma.compress(data, format=lzma.FORMAT_RAW,
                        filters=[{"id": lzma.FILTER_DELTA, "dist": dist}, {"id": lzma.FILTER_LZMA2}])
    ref = lzma.decompress(enc, format=lzma.FORMAT_RAW,
                          filters=[{"id": lzma.FILTER_DELTA, "dist": dist}, {"id": lzma.FILTER_LZMA2}])
    assert ref == data
    # the encoded form of delta alone: out[i] = in[i] + out[i - dist]
    enc_delta = bytes((data[i] - (data[i - dist] if i >= dist else 0)) & 255 for i in range(len(data)))
    dec = DeltaDecoder(dist)
    out = b"".join(dec.run(enc_delta[i:i + 333]) for i in range(0, len(enc_delta), 333))
    assert out == data


def test_truncated_and_corrupt_chain_files_are_not_opened_wrongly(tmp_path):
    raw = (FIX / "xz-delta2-arm64.xz").read_bytes()
    want = EXPECT["xz-delta2-arm64.xz"]["stream"]
    for n, blob in (("cut", raw[: len(raw) // 2]), ("flip", raw[:200] + bytes([raw[200] ^ 1]) + raw[201:])):
        p = tmp_path / (n + ".xz")
        p.write_bytes(blob)
        tree = scan(tmp_path / n, p)
        assert want not in {x.sha256 for x in tree.nodes if x.kind == "file" and x.id}