"""bzip3 files. Fixtures were written by the reference ``bzip3`` 1.4.0 (``bzip3 -e -b 1``) and read back by it
(tests/fixtures/cod10/README.md); the expected SHA-256 values are those of the original files."""

from __future__ import annotations

import hashlib
import io
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, bzip3
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import cod10_bzip3
from firmbom.extract.handlers.cod10_bzip3 import Bzip3Open

FIX = Path(__file__).parent / "fixtures" / "cod10" / "bzip3"
SHA = {
    "text.txt.bz3": "30bdac6298e4a27812cc9fadd59065b64fc125e5e5e8011dbc02f0948e1b40f0",
    "tiny.txt.bz3": "49689b420922ebf9c4079a8a38e08a4b84c3eb233a20c3702ef5f1ede747b993",
    "zeros.dat.bz3": "4cbbd9be0cba685835755f827758705db5a413c5494c34262cd25946a73e7582",
    "repeat.dat.bz3": "3af15c2ef15c6014f11ce1bb735bf6d0136bb335285d1a830d4bb691e27600af",
    "runs.dat.bz3": "3969cf9eb86f8b789febde4fc564ed13db8bc26bcb05fb227a7cda343a4cb6be",
    "rand.bin.bz3": "01696e08c23bf752ee7f4f9ac70607bb1a1af0a9413da1f6a649fa963771cc21",
    "ls.bin.bz3": "2726eb35864608ff34969fbf45ef4afcbba95eefed5ce5653c9c0124c4cd26cf",
    "m0.dat.bz3": "20ad4998c16c2896cab521611b8dcb2e0f731de3be48041023bfdc859c619f5c",
    "m2.dat.bz3": "f0a9c1136a28a7fb7f3b3639d4926e8667cc58b878319208279232c250132fc2",
    "zeros6.bz3": "b69dae56a14d1a8314ed40664c4033ea0a550eea2673e04df42a66ac6b9faf2c",
    "multi.bz3": "14932f0cd00ecc0b2c6445818328696598e2e8cd9a5da7894b95d2301744a84c",
}


def read(name):
    return (FIX / name).read_bytes()


@pytest.mark.parametrize("name", sorted(SHA))
def test_codec_matches_reference_decoder(name):
    out = bzip3.decompress(read(name), 1 << 26)
    assert hashlib.sha256(out).hexdigest() == SHA[name]


def test_fixtures_cover_the_stages_the_encoder_chooses():
    models = set()
    for name in SHA:
        d = read(name)
        pos = 9
        while pos < len(d):
            cs = struct.unpack_from("<I", d, pos)[0]
            blk = d[pos + 8:pos + 8 + cs]
            models.add("raw" if struct.unpack_from("<i", blk, 4)[0] == -1 else blk[8])
            pos += 8 + cs
    # stored, RLE only, RLE + LZP. The reference encoder always chose the RLE stage for the data tried, so models 0 and 2
    # (no RLE) have no fixture: their decode path is the same code without the stage
    assert {"raw", 4, 6} <= models
    assert struct.unpack_from("<I", read("multi.bz3"), 5)[0] == 1 << 20


@pytest.mark.parametrize("name", ["text.txt.bz3", "zeros.dat.bz3", "multi.bz3", "tiny.txt.bz3"])
def test_handler_opens_files(tmp_path, name):
    p = tmp_path / name
    p.write_bytes(read(name))
    tree = Extractor(tmp_path / "w").scan(p)
    assert tree.nodes[0].fmt == "bzip3"
    kids = [n for n in tree.nodes if n.kind == "file" and n.path.startswith(tree.nodes[0].path + "/")]
    assert kids and kids[0].sha256 == SHA[name]
    assert kids[0].path.rsplit("/", 1)[1] == name[:-4]


def test_large_stream_is_named_not_decoded(tmp_path):
    p = tmp_path / "z.bz3"
    p.write_bytes(read("zeros6.bz3"))  # 6 MiB original: over the decoder's limit
    tree = Extractor(tmp_path / "w").scan(p)
    assert tree.nodes[0].fmt == "bzip3" and len(tree.nodes) == 2 and tree.nodes[1].kind == "other"
    assert "not decoded" in str(tree.nodes[0].meta)
    assert len(bzip3.decompress(read("zeros6.bz3"), 1 << 26)) == 6 << 20  # the codec itself still decodes it

def test_damaged_blocks_are_refused():
    d = bytearray(read("repeat.dat.bz3"))
    for pos in (20, 100, len(d) - 3):
        b = bytearray(d)
        b[pos] ^= 0x10
        with pytest.raises(CodecError):
            bzip3.decompress(bytes(b), 1 << 26)
    with pytest.raises(CodecError):
        bzip3.decompress(bytes(d[:-5]), 1 << 26)
    with pytest.raises(CodecError):
        bzip3.decompress(bytes(d), 100)  # output limit


def test_first_block_kept_when_a_later_block_is_damaged(tmp_path):
    d = bytearray(read("multi.bz3"))
    cs = struct.unpack_from("<I", d, 9)[0]
    second = 9 + 8 + cs
    d[second + 12] ^= 0x55
    p = tmp_path / "m.bz3"
    p.write_bytes(bytes(d))
    tree = Extractor(tmp_path / "w").scan(p)
    kids = [n for n in tree.nodes if n.kind == "file" and n.path != "m.bz3"]
    assert kids and kids[0].size == 1 << 20


def test_probe_rejects_noise_and_bad_sizes():
    h = Bzip3Open()
    r = random.Random(1)
    for _ in range(100):
        blob = b"BZ3v1" + bytes(r.randrange(256) for _ in range(200))
        assert h.probe(io.BytesIO(blob), 0, len(blob)) is None
    good = read("text.txt.bz3")
    assert h.probe(io.BytesIO(good), 0, len(good)) is not None
    bad = bytearray(good)
    bad[5:9] = struct.pack("<I", 100)  # block size under the minimum
    assert h.probe(io.BytesIO(bytes(bad)), 0, len(bad)) is None
    bad = bytearray(good)
    bad[13:17] = struct.pack("<I", 1 << 30)  # original size over the block size
    assert h.probe(io.BytesIO(bytes(bad)), 0, len(bad)) is None
