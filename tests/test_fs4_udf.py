"""UDF 2.50: metadata partition and virtual (VAT) partition volumes: handlers/udf.py. Fixtures: tests/fixtures/fs4/README.md.
The Linux udf driver read both images back to a tree identical to the source (see the README)."""

from __future__ import annotations

import random
import struct

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import udf
from test_fs4_common import entries, load_image, manifest, run_handler


@pytest.mark.parametrize("name", ["udf_umeta.img.gz", "udf_uvat.img.gz"])
def test_volume_matches_the_source_tree(tmp_path, name):
    p = tmp_path / "u.img"
    p.write_bytes(load_image(name))
    tree = Extractor(tmp_path / "w").scan(p)
    assert tree.nodes[0].fmt == "udf"
    assert entries(tree) == manifest("udf_mini.manifest")


def test_vat_is_found_before_trailing_blocks_and_missing_vat_is_not_guessed(tmp_path):
    image = load_image("udf_uvat.img.gz")
    # an extra zero tail (a volume padded to a larger image): the table is still found within 64 blocks
    ctx = run_handler(udf.Udf(), image + bytes(2048 * 8), tmp_path)
    assert ctx is not None and len(ctx.entries) == 82
    # the last recorded block (the VAT) cut off: a read of the virtual partition fails and nothing is invented
    ctx = run_handler(udf.Udf(), image[:-2048 * 3], tmp_path)
    assert ctx is None or not any(e for e in ctx.entries if getattr(e, "kind", "") == "file")


def test_vat_entries_pointing_outside_the_volume_do_not_crash(tmp_path):
    image = bytearray(load_image("udf_uvat.img.gz"))
    vat_blk = len(image) // 2048 - 1
    for i in range(0, 40):
        struct.pack_into("<I", image, vat_blk * 2048 + 176 + 152 + i * 4, 0x7FFFFFF0 + i)
    ctx = run_handler(udf.Udf(), bytes(image), tmp_path)
    assert ctx is not None and (ctx.warnings or len(ctx.entries) < 82)  # damage is reported or drops entries, never silent


def test_random_data_does_not_match(tmp_path):
    assert run_handler(udf.Udf(), random.Random(3).randbytes(1 << 19), tmp_path) is None