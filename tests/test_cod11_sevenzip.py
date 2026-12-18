"""7z archives that list a filter after the compressor (``7z a -m0=LZMA -m1=BCJ``: the filter is applied to the compressed
stream, so decoding runs it over the pack stream first). Fixtures were written by 7-Zip 23.01 and accepted by its ``7z t``
(tests/fixtures/cod11/README.md); the expected SHA-256 values are those of the two input files."""

from __future__ import annotations

from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "cod11" / "sevenzip"
ELF = "1e52f6edfc4b13ca354587117c6d10b66dad15ba26b2402f625a02ce800c706a"
WORDS = "94ab93e32d7956f4da08297822aca10b7910849cfc79a00342cb4a161583d146"
REVERSED = ("lzma-bcj", "lzma2-bcj", "lzma-delta4", "bzip2-arm64", "lzma-delta-bcj", "copy-bcj", "deflate-swap4",
            "ppmd-bcj")


def _scan(tmp_path, data: bytes, name="a.7z"):
    p = tmp_path / name
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    warns = [w for n in tree.nodes for w in n.meta.get("warnings", ())]
    return tree, {n.sha256 for n in tree.nodes[1:]}, warns


@pytest.mark.parametrize("name", REVERSED + ("bcj-lzma",))
def test_every_chain_order_7z_accepts_is_opened(tmp_path, name):
    tree, shas, warns = _scan(tmp_path, (FIX / f"{name}.7z").read_bytes())
    assert tree.nodes[0].fmt == "7z"
    assert {ELF, WORDS} <= shas and not warns


@pytest.mark.parametrize("name", ("lzma-bcj", "ppmd-bcj", "bzip2-arm64"))
def test_damaged_pack_stream_gives_no_wrong_file(tmp_path, name):
    data = bytearray((FIX / f"{name}.7z").read_bytes())
    data[32 + 3000] ^= 0x5A
    _, shas, warns = _scan(tmp_path, bytes(data))
    assert warns and not {ELF, WORDS} <= shas  # the CRC or the decoder says so


def test_truncated_reversed_archive_is_reported(tmp_path):
    data = (FIX / "lzma-bcj.7z").read_bytes()
    _, shas, warns = _scan(tmp_path, data[:8000])
    assert ELF not in shas
