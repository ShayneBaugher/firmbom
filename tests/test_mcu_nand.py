"""JFFS2 and squashfs behind an OOB area (handlers/nand_oob.py): images from mkfs.jffs2 and mksquashfs of mtd-utils 2.2.0 and
squashfs-tools, with an OOB area of pseudo-random bytes (as ECC looks) written after every page by the test."""

from __future__ import annotations

import hashlib
import io
import random
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import nand_oob

FIX = Path(__file__).parent / "fixtures" / "mcu" / "nand"


def expected() -> dict[str, str]:
    out = {}
    for line in (FIX / "files.sha256.txt").read_text().splitlines():
        digest, name = line.split(None, 1)
        out[name.strip().lstrip("./")] = digest
    return out


def add_oob(data: bytes, page: int, oob: int, seed: int = 1) -> bytes:
    rng = random.Random(seed)
    out = bytearray()
    for i in range(0, len(data), page):
        out += data[i:i + page].ljust(page, b"\xff")
        out += bytes(rng.getrandbits(8) for _ in range(oob))
    return bytes(out)


def files_of(tmp_path: Path, data: bytes):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / "dump.bin"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    got = {}
    for n in tree.nodes:
        if n.kind == "file" and n.path.count("/") >= 2:
            got["/".join(n.path.split("/")[2:])] = hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
    return tree, got


def test_the_plain_images_open_without_the_oob_step(tmp_path):
    for name in ("base.jffs2", "base.squashfs"):
        tree, got = files_of(tmp_path / name, (FIX / name).read_bytes())
        assert not any(n.fmt == "nand-oob" for n in tree.nodes)
        want = {rel.rsplit("/", 1)[-1]: digest for rel, digest in expected().items()}
        assert {k.rsplit("/", 1)[-1]: v for k, v in got.items()} == want, name


@pytest.mark.parametrize("page,oob", [(2048, 64), (2048, 128), (4096, 128), (512, 16)])
def test_jffs2_behind_oob(tmp_path, page, oob):
    plain = (FIX / "base.jffs2").read_bytes()
    tree, got = files_of(tmp_path, add_oob(plain, page, oob))
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "nand-oob" and root.meta["format_info"]["nand"]["page_size"] == page
    for rel, digest in expected().items():
        assert any(k.endswith(rel) and v == digest for k, v in got.items()), (rel, sorted(got))


@pytest.mark.parametrize("page,oob", [(2048, 64), (4096, 128), (512, 16)])
def test_squashfs_behind_oob(tmp_path, page, oob):
    plain = (FIX / "base.squashfs").read_bytes()
    tree, got = files_of(tmp_path, add_oob(plain, page, oob, seed=3))
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "nand-oob"
    for rel, digest in expected().items():
        assert any(k.endswith(rel) and v == digest for k, v in got.items()), (rel, sorted(got))


def test_detection_names_the_file_system_and_layout():
    plain = (FIX / "base.jffs2").read_bytes()
    got = nand_oob.detect(io.BytesIO(add_oob(plain, 2048, 64)), 0, len(plain) // 2048 * 2112)
    assert got == ("jffs2", 2048, 64, None)
    sq = (FIX / "base.squashfs").read_bytes()
    got = nand_oob.detect(io.BytesIO(add_oob(sq, 2048, 64)), 0, len(sq) // 2048 * 2112)
    assert got == ("squashfs", 2048, 64, None)


@pytest.mark.parametrize("name", ["base.jffs2", "base.squashfs"])
def test_plain_images_are_never_taken_for_oob_dumps(name):
    data = (FIX / name).read_bytes()
    assert nand_oob.detect(io.BytesIO(data), 0, len(data)) is None
    padded = data + b"\xff" * (-len(data) % 2112)  # a size that happens to fit a layout
    assert nand_oob.detect(io.BytesIO(padded), 0, len(padded)) is None


def test_random_data_with_the_magic_is_left_alone():
    rng = random.Random(9)
    for magic in (b"\x85\x19", b"hsqs", b"UBI#"):
        blob = magic + bytes(rng.getrandbits(8) for _ in range(2112 * 80))
        blob = blob[:2112 * 80]
        assert nand_oob.detect(io.BytesIO(blob), 0, len(blob)) is None


def test_truncated_dump_is_still_recognised_up_to_the_last_whole_page(tmp_path):
    plain = (FIX / "base.jffs2").read_bytes()
    dump = add_oob(plain, 2048, 64)[:2112 * 20]
    got = nand_oob.detect(io.BytesIO(dump), 0, len(dump))
    assert got is not None and got[0] == "jffs2"
