"""Xpress-Huffman decoder: the cooperative check changes nothing in the output and can stop the decode (fixtures and
expected hashes of tests/test_cod7_mam.py, whose independent decoder values they are)."""

from __future__ import annotations

import hashlib

import pytest

from firmbom.extract.codecs import msxca
from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.handlers.cod7_mam import Mam
from test_cod7_mam import FIX, SHA, parts


class Stop(Exception):
    pass


@pytest.mark.parametrize("name", sorted(SHA))
def test_output_is_identical_with_a_check(name):
    d, hl, size = parts(name)
    calls = []
    out = msxca.xpress_huffman(d[hl:], size, lambda: calls.append(1))
    assert hashlib.sha256(out).hexdigest() == SHA[name] and out == msxca.xpress_huffman(d[hl:], size)
    assert calls


def test_check_is_called_per_block_and_inside_one():
    d, hl, size = parts("superfetch.mam")
    calls = []
    msxca.xpress_huffman(d[hl:], size, lambda: calls.append(1))
    assert len(calls) >= 10  # one per block at least


def test_a_raising_check_stops_the_decode_in_the_first_and_in_a_later_block():
    d, hl, size = parts("superfetch.mam")
    for n in (1, 3, 9):
        count = []

        def check():
            count.append(1)
            if len(count) == n:
                raise Stop

        with pytest.raises(Stop):
            msxca.xpress_huffman(d[hl:], size, check)
        assert len(count) == n


def test_the_handler_passes_the_scan_check(tmp_path):
    p = tmp_path / "x.mam"
    p.write_bytes((FIX / "notepadpp.pf").read_bytes())
    ctx = ExtractContext(BlobStore(tmp_path / "bl"), Limits(), tmp_path)
    calls = []
    real = ctx.check
    ctx.check = lambda: (calls.append(1), real())[1]
    h = Mam()
    with open(p, "rb") as f:
        m = h.probe(f, 0, p.stat().st_size)
    h.extract(p, 0, None, ctx, m)
    assert len(calls) >= 2  # the handler's own, then the codec's
