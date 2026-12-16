"""PKWARE DCL implode (zip method 10). Streams from StormLib's pklib (``dcl_*.bin``) and from the test encoder; every stream
was also decoded by zlib's contrib/blast (tests/fixtures/cod4/README.md)."""

from __future__ import annotations

import io
import random
import struct
import sys
import zipfile
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "cod4"))
import make_dcl as MK  # noqa: E402

from firmbom.extract.codecs import CodecError, OutputLimit  # noqa: E402
from firmbom.extract.codecs import dcl  # noqa: E402
from firmbom.extract.handlers import cod_zipmethods as M  # noqa: E402

FIX = Path(__file__).parent / "fixtures" / "cod4" / "dcl"
IN = MK.inputs()


def zip_with(name: str, method: int, comp: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(data)
    nm = name.encode()
    local = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0, method, 0, 0x21, crc, len(comp), len(data), len(nm), 0) + nm + comp
    cd = struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 0, method, 0, 0x21, crc, len(comp), len(data), len(nm),
                     0, 0, 0, 0, 0, 0) + nm
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(cd), len(local), 0)
    return local + cd + end


@pytest.mark.parametrize("name,bits", [("small", 4), ("mid", 5), ("big", 6), ("runs", 6)])
def test_stormlib_streams_decode_exactly(name, bits):
    comp = (FIX / f"dcl_{name}.bin").read_bytes()
    assert comp[:2] == bytes([0, bits])
    out, used = dcl.explode(comp, 1 << 20)
    assert out == IN[name] and used == len(comp)


@pytest.mark.parametrize("name", sorted(IN))
@pytest.mark.parametrize("ascii_mode", [False, True])
def test_encoder_streams_decode_in_both_literal_modes(name, ascii_mode):
    bits = 4 if len(IN[name]) < 0x600 else 5 if len(IN[name]) < 0xC00 else 6
    comp = MK.encode(IN[name], ascii_mode, bits)
    assert comp[0] == int(ascii_mode)
    assert dcl.decompress(comp, 1 << 20) == IN[name]


@pytest.mark.parametrize("name", ["small", "big"])
def test_zip_member_of_method_10_is_decoded_and_checked(name):
    comp = (FIX / f"dcl_{name}.bin").read_bytes()
    z = zipfile.ZipFile(io.BytesIO(zip_with("data.bin", 10, comp, IN[name])))
    zi = z.infolist()[0]
    assert M.member(z.fp, zi, 1 << 20) == IN[name]


def test_member_with_a_wrong_size_or_crc_is_refused():
    comp = (FIX / "dcl_small.bin").read_bytes()
    z = zipfile.ZipFile(io.BytesIO(zip_with("data.bin", 10, comp, IN["small"][:-1] + b"?")))
    with pytest.raises(M.MemberError):
        M.member(z.fp, z.infolist()[0], 1 << 20)


def test_damage_raises_codec_errors_only():
    comp = (FIX / "dcl_big.bin").read_bytes()
    for bad in (comp[:2], comp[:40], comp[: len(comp) // 2], b"", b"\x02\x04abc", b"\x00\x07abc", b"\x00\x04" + b"\xff" * 64):
        with pytest.raises(CodecError):
            dcl.decompress(bad, 1 << 20)
    with pytest.raises(OutputLimit):
        dcl.decompress(comp, 100)
    r = random.Random(4)
    for _ in range(60):
        blob = bytes([r.randrange(2), r.randrange(4, 7)]) + bytes(r.getrandbits(8) for _ in range(r.randrange(0, 300)))
        try:
            dcl.decompress(blob, 4096)
        except CodecError:
            pass


def test_match_before_start_is_refused():
    # binary mode, dictionary 4: a match (flag 1) as the very first item has nothing to copy from
    with pytest.raises(CodecError):
        dcl.decompress(bytes([0, 4, 0b00000011, 0, 0, 0, 0, 0]), 100)
