"""Windows MAM (Xpress-Huffman, single and multi-block). Samples: MIT-licensed SysMainView set (fixtures/cod7/README.md).

The expected SHA-256 values are those of dissect.util 3.x's independent decoder (superfetch.mam, ten blocks) and of its
output cut to the size the header states (notepadpp.pf)."""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

import pytest

from firmbom.extract.codecs import CodecError, msxca
from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "cod7" / "mam"
SHA = {"notepadpp.pf": "4364cfe399d3f6c0b5fef36e60ba501d3998175038a33b8b560f34e57de5b737",
       "superfetch.mam": "d2a266afaf76c9eb2673d65e0493a671218070b86cc9824dd61e3224f30ff455"}


def parts(name):
    d = (FIX / name).read_bytes()
    return d, (12 if d[3] == 0x84 else 8), int.from_bytes(d[4:8], "little")


@pytest.mark.parametrize("name", sorted(SHA))
def test_codec_matches_independent_decoder(name):
    d, hl, size = parts(name)
    out = msxca.xpress_huffman(d[hl:], size)
    assert len(out) == size and hashlib.sha256(out).hexdigest() == SHA[name]


def test_multi_block_stream_has_ten_blocks_and_uses_all_input():
    d, hl, size = parts("superfetch.mam")
    assert size > 9 * 65536
    out, pos, n = bytearray(), 0, 0
    while len(out) < size:
        pos, _ = msxca._block(d[hl:], pos, out, min(size, len(out) + 65536), cross=size)
        n += 1
    assert (n, pos, len(d) - hl) == (10, len(d) - hl, len(d) - hl)


def test_prefetch_content_is_scca():
    d, hl, size = parts("notepadpp.pf")
    out = msxca.xpress_huffman(d[hl:], size)
    assert out[4:8] == b"SCCA" and int.from_bytes(out[12:16], "little") == size  # the file's own length field


def test_truncated_and_damaged_multi_block_streams_are_refused():
    d, hl, size = parts("superfetch.mam")
    for cut in (1, 2, 3, 100, 20000):
        with pytest.raises(CodecError):
            msxca.xpress_huffman(d[hl:-cut], size)
    with pytest.raises(CodecError):
        msxca.xpress_huffman(d[hl:] + b"\x00" * 8, size)  # not all input used
    rnd = random.Random(2)
    for _ in range(30):
        b = bytearray(d[hl:])
        b[rnd.randrange(len(b))] ^= 1 << rnd.randrange(8)
        try:
            out = msxca.xpress_huffman(bytes(b), size)
        except CodecError:
            continue
        assert len(out) == size


@pytest.mark.parametrize("name", sorted(SHA))
def test_handler_opens_files(tmp_path, name):
    p = tmp_path / name
    p.write_bytes((FIX / name).read_bytes())
    tree = Extractor(tmp_path / "w").scan(p)
    assert tree.nodes[0].fmt == "mam"
    files = [n for n in tree.nodes if n.kind == "file" and n.path != tree.nodes[0].path and n.sha256]
    assert [n.sha256 for n in files if n.path.startswith(tree.nodes[0].path + "/")] == [SHA[name]]


def test_handler_reports_the_extra_field(tmp_path):
    p = tmp_path / "s.db"
    p.write_bytes((FIX / "superfetch.mam").read_bytes())
    tree = Extractor(tmp_path / "w").scan(p)
    assert tree.nodes[0].meta["format_info"]["mam"]["extra"] == 0x639AB40E


def test_handler_refuses_garbage_after_the_magic(tmp_path):
    rnd = random.Random(5)
    for i, tag in enumerate((b"MAM\x04", b"MAM\x84", b"MAM\x84")):
        body = bytes(rnd.randrange(256) for _ in range(900))
        p = tmp_path / f"g{i}.bin"
        p.write_bytes(tag + (70000).to_bytes(4, "little") + body)
        tree = Extractor(tmp_path / f"w{i}").scan(p)
        assert len(tree.nodes) == 1 and "mam" not in tree.nodes[0].meta.get("format_info", {})
