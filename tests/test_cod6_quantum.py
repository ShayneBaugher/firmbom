"""Quantum (CAB folder type 2): cabinets cabextract / libmspack 1.11 opens (recipes: fixtures/cod6/README.md)."""

from __future__ import annotations

import hashlib
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, OutputLimit, quantum
from firmbom.extract.handlers import cab

FIX = Path(__file__).parent / "fixtures" / "cod6" / "quantum"

# MD5 of every member as cabextract writes it
EXPECT = {
    "mszip_lzx_qtm.cab": {"qtm.txt": "98fcfa4962a0f169a3c7fdbcb445cf17"},
    "cve-2010-2801-qtm-flush.cab": {"zeroes": "42e8928e055cded6e5f32491a281ce92"},
    "text18.cab": {"notes.txt": "2ada2485c5fb18e1b0f32ef411a93605", "b.bin": "ccfd0ccb93d1d036e30b1c3310978709"},
    "win10.cab": {"w.txt": "0ead75e2eb315f171fef37fddc5ebbed"},
    "win21.cab": {"w2.txt": "e129c616ae16ddfb1ca1f06a2cd0d0f0", "z.bin": "874410694fa6ef97accb67ea8decd9ca"},
}


def folder_blocks(path: Path, kind: str = "quantum"):
    """(window bits, payloads, uncompressed size, members) of the first Quantum folder of a cabinet."""
    with open(path, "rb") as f:
        h = cab.parse_header(f, 0, path.stat().st_size)
        for idx, fo in enumerate(h["folders"]):
            if fo["kind"] != kind:
                continue
            pos, blocks, usz = fo["start"], [], 0
            for _ in range(fo["blocks"]):
                f.seek(pos)
                _csum, cb, cbu = struct.unpack("<IHH", f.read(8))
                pos += 8 + h["res_data"]
                f.seek(pos)
                blocks.append(f.read(cb))
                pos += cb
                usz += cbu
            return fo["window_bits"], blocks, usz, [m for m in h["files"] if m["folder"] == idx]
    raise AssertionError("no Quantum folder")


@pytest.mark.parametrize("name", sorted(EXPECT))
def test_matches_cabextract(name):
    wb, blocks, usz, members = folder_blocks(FIX / name)
    out = quantum.decompress_folder(blocks, wb, usz)
    got = {m["name"]: hashlib.md5(out[m["offset"]:m["offset"] + m["size"]]).hexdigest() for m in members}
    assert got == EXPECT[name]


def test_real_sample_text():
    wb, blocks, usz, _ = folder_blocks(FIX / "mszip_lzx_qtm.cab")
    assert quantum.decompress_folder(blocks, wb, usz) == b"If you can read this, the Quantum decompressor is working!\n"


@pytest.mark.parametrize("name", ["cve-2014-9556-qtm-infinite-loop.cab", "qtm-max-size-block.cab"])
def test_hostile_cabinets_are_errors_like_in_cabextract(name):
    wb, blocks, usz, _ = folder_blocks(FIX / name)
    with pytest.raises(CodecError):
        quantum.decompress_folder(blocks, wb, min(usz, 1 << 22))


def test_bad_window_and_limits():
    with pytest.raises(quantum.QuantumError):
        quantum.decompress(b"\x00" * 8, 9, 10)
    with pytest.raises(quantum.QuantumError):
        quantum.decompress(b"\x00" * 8, 22, 10)
    wb, blocks, usz, _ = folder_blocks(FIX / "win21.cab")
    with pytest.raises(OutputLimit):
        quantum.decompress_folder(blocks, wb, usz, max_out=1000)


def test_truncated_and_corrupt_never_loop_or_crash():
    wb, blocks, usz, _ = folder_blocks(FIX / "win10.cab")
    rng = random.Random(8)
    for cut in (1, 100, len(blocks[0]) // 2, len(blocks[0]) - 1):
        try:
            out = quantum.decompress_folder([blocks[0][:cut]] + blocks[1:], wb, usz)
        except CodecError:
            continue
        assert len(out) == usz
    for _ in range(6):
        bad = [bytearray(b) for b in blocks]
        for _ in range(4):
            b = bad[rng.randrange(len(bad))]
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        try:
            out = quantum.decompress_folder([bytes(b) for b in bad], wb, usz)
        except CodecError:
            continue
        assert len(out) == usz


def test_encoder_roundtrip_small_inputs():
    import qtm_encoder

    rng = random.Random(2)
    for wb in (10, 12, 16):
        data = b"".join(rng.choice([b"abc", b"abcd", b"xyz" * 5, bytes([rng.getrandbits(8)])]) for _ in range(3000))
        blocks = qtm_encoder.encode(data[:40000], wb)
        assert quantum.decompress_folder([b for b, _ in blocks], wb, sum(u for _, u in blocks)) == data[:40000]
