"""The small codecs (extract/codecs) against output of the reference compressors (tests/fixtures/codecs/README.md)."""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, OutputLimit, fastlz, heatshrink, lz4block, lzf, lzjb, lzss, quicklz

FIX = Path(__file__).parent / "fixtures" / "codecs"
MANIFEST = json.loads((FIX / "manifest.json").read_text())
BIG = 1 << 20


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def cases(codec: str):
    return [(codec, k) for k in sorted(MANIFEST.get(codec, {}))]


def decode(codec: str, data: bytes, max_out: int, meta: dict | None = None) -> bytes:
    meta = meta or {}
    if codec in ("fastlz1", "fastlz2"):
        return fastlz.decompress(data, max_out)
    if codec == "lzf":
        return lzf.decompress(data, max_out)
    if codec == "lzjb":
        return lzjb.decompress(data, max_out)
    if codec == "lzss":
        return lzss.decompress(data, max_out)
    if codec.startswith("qlz"):
        return quicklz.decompress(data, max_out)
    if codec == "lz4":
        return lz4block.decompress(data, max_out)
    if codec == "heatshrink":
        return heatshrink.decompress(data, max_out, meta["window"], meta["lookahead"])
    raise AssertionError(codec)


ALL = [c for codec in MANIFEST for c in cases(codec)]


@pytest.mark.parametrize("codec,case", ALL)
def test_reference_output_decodes(codec, case):
    meta = MANIFEST[codec][case]
    comp = (FIX / codec / f"{case}.bin").read_bytes()
    if codec == "lzjb":
        out = lzjb.decompress(comp, BIG, out_size=meta["raw_len"])
    else:
        out = decode(codec, comp, BIG, meta)
    assert len(out) == meta["raw_len"]
    assert sha(out) == meta["raw_sha256"]


def test_every_codec_has_fixtures():
    for codec in ("fastlz1", "fastlz2", "lzf", "lzjb", "lzss", "qlz1", "qlz2", "qlz3", "lz4", "heatshrink"):
        assert len(MANIFEST.get(codec, {})) >= 5, codec


@pytest.mark.parametrize("codec,case", ALL)
def test_output_limit_is_enforced(codec, case):
    meta = MANIFEST[codec][case]
    if meta["raw_len"] < 40:
        pytest.skip("too short to cut")
    comp = (FIX / codec / f"{case}.bin").read_bytes()
    cap = meta["raw_len"] // 2
    try:
        out = decode(codec, comp, cap, meta)
    except OutputLimit:
        return
    except CodecError:
        return  # a format with a size header may reject it differently, but never exceed the cap
    assert len(out) <= cap


@pytest.mark.parametrize("codec,case", ALL)
def test_truncated_input_never_exceeds_or_raises_other(codec, case):
    meta = MANIFEST[codec][case]
    comp = (FIX / codec / f"{case}.bin").read_bytes()
    for cut in (1, len(comp) // 2, len(comp) - 1):
        if cut <= 0 or cut >= len(comp):
            continue
        try:
            out = decode(codec, comp[:cut], BIG, meta)
        except CodecError:
            continue
        assert len(out) <= meta["raw_len"] or codec in ("lzjb",)
        assert sha(out) != meta["raw_sha256"]


def test_garbage_is_bounded():
    rng = random.Random(7)
    codecs = ["fastlz1", "fastlz2", "lzf", "lzjb", "lzss", "qlz1", "qlz2", "qlz3", "lz4", "heatshrink"]
    for _ in range(300):
        blob = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 300)))
        for codec in codecs:
            try:
                out = decode(codec, blob, 5000, {"window": 8, "lookahead": 4})
            except CodecError:
                continue
            assert len(out) <= 5000


def test_garbage_with_qlz_header_is_bounded():
    rng = random.Random(9)
    for level in (1, 2, 3):
        for _ in range(200):
            body = bytes(rng.getrandbits(8) for _ in range(rng.randint(10, 200)))
            hdr = bytes([0x40 | 1 | (level << 2) | 2]) + (len(body) + 9).to_bytes(4, "little") + \
                rng.randint(1, 2000).to_bytes(4, "little")
            try:
                out = quicklz.decompress(hdr + body, 5000)
            except CodecError:
                continue
            assert len(out) <= 5000


def test_lzss_parameter_variant_roundtrip():
    # a hand-made stream in the parameterised layout: 10-bit ring, 6-bit length, big-endian words, relative distance
    p = lzss.Params(index_bits=10, length_bits=6, threshold=2, init_fill=0, layout="be", relative=True)
    lit = b"abcd"
    word = (4 << 6) | (8 - 3)          # distance 4, length 8
    stream = bytes([0b00001111]) + lit + word.to_bytes(2, "big")
    out = lzss.decompress_with(stream, 100, p)
    assert out == b"abcd" + b"abcd" * 2


def test_lzss_okumura_initial_fill():
    # a match into the untouched ring reads the 0x20 fill (position 0, length 3)
    stream = bytes([0x00, 0x00, 0x00])
    assert lzss.decompress(stream, 100) == b"   "


def test_heatshrink_guess_uses_the_callers_check():
    comp = (FIX / "heatshrink" / "w10l4_text.bin").read_bytes()
    want = MANIFEST["heatshrink"]["w10l4_text"]["raw_sha256"]
    out, params = heatshrink.decompress_guess(comp, BIG, lambda b: sha(b) == want)
    assert params == (10, 4) and sha(out) == want
    with pytest.raises(CodecError):
        heatshrink.decompress_guess(comp, BIG, lambda b: False)


def test_heatshrink_rejects_bad_parameters():
    with pytest.raises(CodecError):
        heatshrink.decompress(b"\x00", 10, 3, 3)


def test_lzf_block_framing():
    raw = b"hello hello hello hello"
    comp = lzf.decompress  # noqa: F841 - keep the module imported for the framing helper below
    stored = b"ZV\x01" + len(raw).to_bytes(2, "big") + raw
    assert lzf.decode_blocks(stored, 100) == raw
    with pytest.raises(CodecError):
        lzf.decode_blocks(b"XX\x01\x00\x01a", 100)


def test_fastlz_rejects_unknown_level():
    with pytest.raises(CodecError):
        fastlz.decompress(b"\xe0\x00\x00", 10)


def test_lz4_stated_size_checked():
    with pytest.raises(CodecError):
        lz4block.decompress(bytes([0x10, 0x41]), 10, out_size=5)
