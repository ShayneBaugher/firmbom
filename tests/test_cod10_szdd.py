"""SZDD (COMPRESS.EXE) files. Fixtures were written by Debian's ``mscompress`` and read back by its ``msexpand``
(tests/fixtures/cod10/README.md); the expected SHA-256 values are those of the original files."""

from __future__ import annotations

import hashlib
import io
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, szdd
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.cod10_szdd import Szdd

FIX = Path(__file__).parent / "fixtures" / "cod10" / "szdd"
SHA = {
    "TEXT.TXT_": "30bdac6298e4a27812cc9fadd59065b64fc125e5e5e8011dbc02f0948e1b40f0",
    "ZEROS.DAT_": "9192c25b734fcbadbe32dadc28089c60db0e39f90cc20ce2e5733f57261acc0c",
    "RAND.BIN_": "5a18e1c3c4a71d2f1f4fb5bb6c3e26ea4c19542b0c7588061c0a2694d2ab9594",
    "MIX.DAT_": "e26e965727babdfc3230759badfc414b4e9a3fbe492f88b62faa9d8fdb75eda1",
    "LS.EXE_": "2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf",
}


def split(name):
    d = (FIX / name).read_bytes()
    return d, struct.unpack_from("<I", d, 10)[0]


@pytest.mark.parametrize("name", sorted(SHA))
def test_codec_matches_msexpand(name):
    d, size = split(name)
    out, used = szdd.decompress(d[14:], size)
    assert used == len(d) - 14 and hashlib.sha256(out).hexdigest() == SHA[name]


@pytest.mark.parametrize("name", sorted(SHA))
def test_handler_opens_file(tmp_path, name):
    p = tmp_path / name
    p.write_bytes((FIX / name).read_bytes())
    tree = Extractor(tmp_path / "w").scan(p)
    assert tree.nodes[0].fmt == "szdd"
    kids = [n for n in tree.nodes if n.kind == "file" and n.path.startswith(tree.nodes[0].path + "/")]
    assert [n.sha256 for n in kids][:1] == [SHA[name]]


def test_dropped_character_restored(tmp_path):
    d = bytearray((FIX / "TEXT.TXT_").read_bytes())
    d[9] = ord("T")
    p = tmp_path / "setup.ex_"
    p.write_bytes(bytes(d))
    tree = Extractor(tmp_path / "w").scan(p)
    assert any(n.path.endswith("setup.exT") for n in tree.nodes)


def test_truncated_trailing_and_inflated_are_refused():
    d, size = split("MIX.DAT_")
    h = Szdd()
    assert h.probe(io.BytesIO(d), 0, len(d)) is not None
    for cut in (1, 2, 50, 5000):
        with pytest.raises(CodecError):
            szdd.decompress(d[14:-cut], size)
    big = bytearray(d)
    big[10:14] = struct.pack("<I", (1 << 30))
    assert h.probe(io.BytesIO(bytes(big)), 0, len(big)) is None  # larger than the input can produce / the limit
    bomb = d[:10] + struct.pack("<I", 60 << 20) + d[14:80]
    assert h.probe(io.BytesIO(bomb), 0, len(bomb)) is None


def test_trailing_bytes_are_refused(tmp_path):
    p = tmp_path / "x.dl_"
    p.write_bytes((FIX / "RAND.BIN_").read_bytes() + b"\x00" * 9)
    tree = Extractor(tmp_path / "w").scan(p)
    assert len(tree.nodes) == 1  # named by its magic, nothing emitted from a stream with unused bytes


def test_random_blobs_do_not_match():
    r = random.Random(3)
    h = Szdd()
    for _ in range(100):
        blob = bytes(r.randrange(256) for _ in range(300))
        assert h.probe(io.BytesIO(blob), 0, len(blob)) is None
    # right header, random body: must not open (a decode that happens to reach the size must also use every byte)
    for k in range(20):
        blob = b"SZDD\x88\xf0\x27\x33\x41\x00" + struct.pack("<I", 1000) + bytes(r.randrange(256) for _ in range(300))
        with pytest.raises(CodecError):
            out, used = szdd.decompress(blob[14:], 1000)
            if used != len(blob) - 14:
                raise CodecError("unused input")