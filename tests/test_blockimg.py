"""Android block OTA: new.dat + transfer.list rebuild the partition image."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from firmbom.extract.blockimg import parse_rangeset, parse_transfer_list
from firmbom.extract.engine import Extractor

B = 4096


def _zip(members: dict[str, bytes]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for k, v in members.items():
            z.writestr(k, v)
    return b.getvalue()


def _scan(tmp_path: Path, data: bytes):
    src = tmp_path / "ota.zip"
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def test_rangeset_and_list():
    assert parse_rangeset("4,0,2,5,6") == [(0, 2), (5, 6)]
    for bad in ("3,0,2,5", "2,5,2", "2,0,99999999999"):
        with pytest.raises(ValueError):
            parse_rangeset(bad)
    p = parse_transfer_list("4\n3\n0\n0\nerase 2,0,6\nnew 4,0,2,5,6\nzero 2,2,5\n")
    assert p["total_blocks"] == 3 and not p["incremental"] and [c for c, _ in p["commands"]] == ["erase", "new", "zero"]
    assert parse_transfer_list("4\n3\n0\n0\nbsdiff 0 10 abc 2,0,1 1 2,0,1\n")["incremental"]


def test_full_image_rebuilt(tmp_path: Path):
    new = b"A" * B + b"B" * B + b"C" * B
    tree = _scan(tmp_path, _zip({"system.new.dat": new, "system.transfer.list": b"4\n3\n0\n0\nerase 2,0,6\n"
                                 b"new 4,0,2,5,6\nzero 2,2,5\n", "META-INF/com/google/android/updater-script": b""}))
    img = next(n for n in tree.nodes if n.path.endswith("/system.img"))
    data = tree.blob_path(img).read_bytes()
    assert data == b"A" * B + b"B" * B + b"\x00" * 3 * B + b"C" * B


def test_incremental_and_brotli_reported(tmp_path: Path):
    tree = _scan(tmp_path, _zip({"system.new.dat": b"x" * B, "system.transfer.list": b"4\n1\n0\n0\nmove abc 2,0,1 1 2,3,4\n",
                                 "vendor.new.dat.br": b"\x1b", "vendor.transfer.list": b"4\n1\n0\n0\nnew 2,0,1\n"}))
    assert not any(n.path.endswith((".img")) for n in tree.nodes)
    info = tree.nodes[0].meta.get("format_info", {})
    assert info.get("block_images_incremental") == ["system"] and info.get("block_images_unbuilt") == ["vendor"]


def test_short_dat_is_not_fatal(tmp_path: Path):
    tree = _scan(tmp_path, _zip({"system.new.dat": b"x" * 10, "system.transfer.list": b"4\n2\n0\n0\nnew 2,0,2\n"}))
    assert any(n.path.endswith("/system.new.dat") for n in tree.nodes)
    assert not any(n.path.endswith("/system.img") for n in tree.nodes)

def test_brotli_block_image_when_decoder_installed(tmp_path: Path):
    brotli = pytest.importorskip("brotli")
    raw = b"A" * B + b"B" * B
    tree = _scan(tmp_path, _zip({"system.new.dat.br": brotli.compress(raw), "system.transfer.list": b"4\n2\n0\n0\nnew 2,0,2\n"}))
    img = next(n for n in tree.nodes if n.path.endswith("/system.img"))
    assert tree.blob_path(img).read_bytes() == raw