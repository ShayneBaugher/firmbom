"""aPLib: the codec against streams written by apultra, and the ``AP32`` container (cod5_aplib)."""

from __future__ import annotations

import random
import struct
import zlib
from pathlib import Path

import pytest
from test_cod_support import root_warnings, scan_bytes, sha, shas

from firmbom.extract.codecs import CodecError, OutputLimit, aplib

FIX = Path(__file__).parent / "fixtures" / "cod5" / "aplib"
NAMES = ["one", "two", "runs", "text", "bin", "far", "mid", "rep", "rand"]


def pair(name: str):
    return (FIX / f"ap_{name}.bin").read_bytes(), (FIX / f"in_{name}.bin").read_bytes()


def ap32(packed: bytes, original: bytes, **over) -> bytes:
    f = dict(hsize=24, psize=len(packed), pcrc=zlib.crc32(packed), osize=len(original), ocrc=zlib.crc32(original))
    f.update(over)
    return b"AP32" + struct.pack("<5I", f["hsize"], f["psize"], f["pcrc"], f["osize"], f["ocrc"]) + packed


@pytest.mark.parametrize("name", NAMES)
def test_apultra_streams_decode_exactly(name):
    comp, want = pair(name)
    out, used = aplib.decompress_ex(comp, 1 << 20)
    assert out == want and used == len(comp)


def test_the_streams_use_every_code():
    """The 40 KB text, the far-offset input and the repeated block between them reach each of the five codes."""
    seen = set()
    orig = aplib.copy_match

    def spy(out, dist, length, max_out):
        seen.add("far" if dist >= 32000 else "mid" if dist >= 1280 else "near" if dist >= 128 else "short")
        return orig(out, dist, length, max_out)

    aplib.copy_match = spy
    try:
        for n in ("text", "far", "mid", "rep", "bin"):
            aplib.decompress(pair(n)[0], 1 << 20)
    finally:
        aplib.copy_match = orig
    assert seen == {"far", "mid", "near", "short"}


def test_output_limit_and_cut_streams_are_refused():
    comp, want = pair("text")
    with pytest.raises(OutputLimit):
        aplib.decompress(comp, len(want) - 1)
    for cut in (1, 2, len(comp) // 2, len(comp) - 1):
        with pytest.raises(CodecError):
            aplib.decompress(comp[:cut], 1 << 20)
    with pytest.raises(CodecError):
        aplib.decompress(b"", 10)


def test_repeat_before_any_offset_and_random_input_do_not_crash():
    with pytest.raises(CodecError):
        aplib.decompress(bytes([0x41, 0x80 | 0x00, 0x00, 0x00]), 100)  # '10' + gamma 2 right after the first literal
    rnd = random.Random(4)
    for _ in range(300):
        blob = bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 60)))
        try:
            out = aplib.decompress(blob, 5000)
        except CodecError:
            continue
        assert len(out) <= 5000


@pytest.mark.parametrize("name", ["text", "far", "runs"])
def test_ap32_container_is_opened(tmp_path, name):
    comp, want = pair(name)
    tree = scan_bytes(tmp_path, "pack.ap", ap32(comp, want))
    assert sha(want) in shas(tree)
    assert not root_warnings(tree)


def test_ap32_inside_a_blob_is_carved(tmp_path):
    comp, want = pair("mid")
    blob = bytes(random.Random(1).randrange(256) for _ in range(700)) + ap32(comp, want) + b"\x00" * 100
    tree = scan_bytes(tmp_path, "blob.bin", blob)
    assert sha(want) in shas(tree)


def test_ap32_with_a_different_crc_is_opened_with_a_warning(tmp_path):
    comp, want = pair("mid")
    tree = scan_bytes(tmp_path, "pack.ap", ap32(comp, want, ocrc=1))
    assert sha(want) in shas(tree)
    assert any("CRC-32" in w for w in root_warnings(tree))


@pytest.mark.parametrize("over", [
    dict(osize=1), dict(hsize=20), dict(psize=0), dict(psize=1 << 30), dict(osize=0), dict(osize=10**9),
])
def test_ap32_with_wrong_lengths_is_not_opened(tmp_path, over):
    comp, want = pair("mid")
    tree = scan_bytes(tmp_path, "pack.ap", ap32(comp, want, **over))
    assert sha(want) not in shas(tree)


def test_ap32_cut_short_or_with_a_damaged_stream_is_not_opened(tmp_path):
    comp, want = pair("text")
    full = ap32(comp, want)
    assert sha(want) not in shas(scan_bytes(tmp_path, "cut.ap", full[: len(full) // 2]))
    bad = bytearray(full)
    bad[24 + len(comp) // 2] ^= 0x55
    assert sha(want) not in shas(scan_bytes(tmp_path, "bad.ap", bytes(bad)))


def test_random_bytes_with_the_magic_do_not_match(tmp_path):
    rnd = random.Random(9)
    blob = b"AP32" + bytes(rnd.randrange(256) for _ in range(2000))
    tree = scan_bytes(tmp_path, "rand.ap", blob)
    assert len(tree.nodes) == 1  # nothing was extracted from it
