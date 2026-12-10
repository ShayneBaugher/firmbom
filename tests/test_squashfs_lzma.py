"""LZMA1 squashfs blocks (compression id 2): both framings the vendors write."""

from __future__ import annotations

import lzma
import struct

from firmbom.extract.handlers.fs_a import _register_lzma_compressor


def _compressor():
    _register_lzma_compressor()
    from PySquashfsImage import compressor
    return compressor.compressors[2]()


DATA = b"squashfs metadata block " * 400


def test_complete_lzma_stream():
    blk = lzma.compress(DATA, format=lzma.FORMAT_ALONE)
    assert _compressor().uncompress(blk, len(blk), len(DATA)) == DATA


def test_props_dictionary_and_raw_stream():
    filt = [{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 23, "lc": 3, "lp": 0, "pb": 2}]
    raw = lzma.compress(DATA, format=lzma.FORMAT_RAW, filters=filt)
    blk = bytes([0x5D]) + struct.pack("<I", 1 << 23) + raw  # 5-byte header, no size field
    assert _compressor().uncompress(blk, len(blk), len(DATA)) == DATA
