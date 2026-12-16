"""bsdiff patches written by bsdiff 4.3-23 (Debian, BSDIFF40) and Matthew Endsley's bsdiff (ENDSLEY/BSDIFF43); the
reference ``bspatch`` of each tool rebuilt ``new.bin`` from ``old.bin`` (see fixtures/cod4/README.md)."""

from __future__ import annotations

import bz2
import sys
from pathlib import Path

import pytest
from test_cod_support import scan_bytes, sha, shas

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "cod4"))
from make_inputs import old_new  # noqa: E402

from firmbom.extract.codecs import CodecError, OutputLimit  # noqa: E402
from firmbom.extract.codecs import bsdiff as B  # noqa: E402

FIX = Path(__file__).parent / "fixtures" / "cod4" / "bsdiff"
OLD, NEW = old_new()


@pytest.mark.parametrize("name", ["p40", "p43"])
def test_apply_equals_reference_bspatch(name):
    patch = (FIX / f"{name}.patch").read_bytes()
    p = B.parse(patch, 1 << 20)
    assert p.new_size == len(NEW) and p.base_min_size <= len(OLD)
    assert B.apply(p, OLD) == NEW


def test_empty_base_patch_is_the_new_file_and_opens_whole(tmp_path):
    patch = (FIX / "pee43.patch").read_bytes()
    p = B.parse(patch, 1 << 20)
    assert p.base_free and B.apply(p, b"") == NEW
    tree = scan_bytes(tmp_path, "empty-base.patch", patch)
    assert sha(NEW) in shas(tree)


@pytest.mark.parametrize("name", ["p40", "p43"])
def test_patch_with_a_base_stores_the_extra_block_and_stays_named(tmp_path, name):
    patch = (FIX / f"{name}.patch").read_bytes()
    p = B.parse(patch, 1 << 20)
    tree = scan_bytes(tmp_path, f"{name}.patch", patch)
    assert tree.nodes[0].fmt == "bsdiff"
    if p.extra:
        assert sha(p.extra) in shas(tree)
    assert any("base" in w for w in tree.nodes[0].meta["warnings"])
    assert sha(NEW) not in shas(tree)


def test_synthetic_patch_round_trip():
    patch = B.make40(OLD, NEW)
    assert B.apply(B.parse40(patch, 1 << 20), OLD) == NEW


def test_damage_is_refused():
    d = bytearray((FIX / "p40.patch").read_bytes())
    with pytest.raises(CodecError):
        B.parse40(bytes(d[:60]), 1 << 20)  # cut inside the control block
    bad = bytearray(d)
    bad[24:32] = (len(NEW) + 1).to_bytes(8, "little")  # new size no longer the sum of the triples
    with pytest.raises(CodecError):
        B.parse40(bytes(bad), 1 << 20)
    with pytest.raises(OutputLimit):
        B.parse40(bytes(d), 100)
    p43 = (FIX / "p43.patch").read_bytes()
    with pytest.raises(CodecError):
        B.parse43(p43[:-8], 1 << 20)
    with pytest.raises(CodecError):
        B.parse43(p43[:24] + bz2.compress(b"\x00" * 30), 1 << 20)


def test_random_bytes_are_not_a_bsdiff_patch(tmp_path):
    import random

    r = random.Random(3)
    blob = b"BSDIFF40" + bytes(r.getrandbits(8) for _ in range(4000))
    tree = scan_bytes(tmp_path, "noise.bin", blob)
    assert tree.nodes[0].fmt != "bsdiff"
