"""SquashFS 2.x/3.x little-endian ``zlqs`` variant: handlers/fs5_squashfs_zlqs.py. Fixtures: tests/fixtures/fs5/README.md
(the six unblob "nonstandard" little-endian inputs); expected hashes are those of the files unblob extracts."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs5_squashfs_zlqs
from test_fs4_common import run_handler

FIX = Path(__file__).parent / "fixtures" / "fs5"
APPLES = {  # apple1..4.txt
    "6181259c6b2ca629a56920b422e9a8f212a4d0bcead923df92dbd66fbb7e1c30",
    "919fc82d6f1031d305dbce2fc5a74a6df5ddf2da472ee4d137c681cef28d4aff",
    "2d95014ed3f24e86ce5fc3a4529f057d7b2318d9b24b54f2e9476b154bd21ec6",
    "08d9b05b15b998f2dbc741399fef4350c7863cc85df2305d7da4e83e8c8a959d",
}
APPLE_CHERRY = {"303980bcb9e9e6cdec515230791af8b0ab1aaa244b58a8d99152673aa22197d0",
                "86baf3529da550a44b0681ffa031b6b676e620e9e06dc5ac1119d0cd21cbcf55"}
CASES = [
    ("squashfs_v2_nonstandard.squashfs_v2.0_le.bin", APPLES),
    ("squashfs_v2_nonstandard.squashfs_v2.1_le.bin", APPLES),
    ("squashfs_v3_nonstandard.squashfs_v3.le.1kpad.bin", APPLES),
    ("squashfs_v3_nonstandard.squashfs_v3.le.4kpad.bin", APPLES),
    ("squashfs_v3_nonstandard.squashfs_v3.le.nopad.bin", APPLES),
    ("squashfs_v3_nonstandard.squashfs_v3_le.bin", APPLE_CHERRY),
]


@pytest.mark.parametrize("name,expected", CASES)
def test_unblob_sample_opens_with_the_same_files(tmp_path, name, expected):
    tree = Extractor(tmp_path / "w").scan(FIX / name)
    assert tree.nodes[0].fmt == "squashfs"
    got = {n.sha256 for n in tree.nodes if n.kind == "file" and n.path != tree.nodes[0].path}
    assert expected <= got
    assert not any("zlib" in n.path for n in tree.nodes)  # no carved zlib streams: the tree was read


def test_truncated_or_damaged_images_do_not_crash(tmp_path):
    h = fs5_squashfs_zlqs.SquashfsZlqs()
    data = (FIX / CASES[0][0]).read_bytes()
    for cut in (4, 60, 119, 130, 200):
        run_handler(h, data[:cut], tmp_path)  # a probe refusal or a partial tree; never an exception
    for pos in (8, 28, 30, 34, 43, 51, 59, 63):
        bad = bytearray(data)
        bad[pos:pos + 4] = b"\xff\xff\xff\xff"
        run_handler(h, bytes(bad), tmp_path)


def test_random_and_bare_magic_do_not_match(tmp_path):
    h = fs5_squashfs_zlqs.SquashfsZlqs()
    assert run_handler(h, random.Random(3).randbytes(4096), tmp_path) is None
    assert run_handler(h, b"zlqs" + bytes(4092), tmp_path) is None
    assert run_handler(h, b"zlqs" + random.Random(4).randbytes(4092), tmp_path) is None
