"""F2FS compressed files (f2fs.py): LZ4 and LZO clusters built by the f2fs-tools ``sload.f2fs -c``."""

from __future__ import annotations

import gzip
import hashlib
import io
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import f2fs as F

FX = Path(__file__).parent / "fixtures" / "and3"
# `sha256sum` of the source tree the images were made from (tests/fixtures/and3/README.md)
SUMS = {
    "small.txt": "2f73a284b11665a1dc96880b49f53aa4ca11deec03b1bb6a61a801f08bb680b7",
    "text_40k.txt": "7ccfa453b6030e9acd850f859e0359f8100d65f58caf5b81e35a3366a6fcedd6",
    "mix.bin": "b64c166ca5bc88fe7a161dbd9146f51f8a38f29bb8f4a81d75e35cc59f108777",
    "random_20k.bin": "fe9e156ad933f3f33cfd418d1e93a95de90b7bd20f8e02fde9115e28de6128b5",
    "zeros_64k.bin": "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31",
    "big_repeat.bin": "386eda649849ee8e5e075849960b6c2a6943568579a4aac8fdb0ed7c9bf68e32",
    "dir/text_odd.txt": "cce322698890edfe591987969d84bc46bb13f28d774f91a46cb5052a533ac7e8",
}


def _image(alg: str) -> bytes:
    return gzip.decompress((FX / f"acme_f2fs_compress_{alg}.img.gz").read_bytes())


def _scan(tmp_path: Path, data: bytes):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / "userdata.img"
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def _hashes(tree) -> dict[str, str]:
    out = {}
    for n in tree.nodes:
        rel = n.path.split("/", 1)[1] if "/" in n.path else ""
        if rel in SUMS:
            out[rel] = hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
    return out


@pytest.mark.parametrize("alg", ["lz4", "lzo"])
def test_compressed_files_match_the_source_tree(tmp_path, alg):
    tree = _scan(tmp_path, _image(alg))
    assert tree.nodes[0].fmt == "f2fs"
    assert _hashes(tree) == SUMS
    assert not tree.nodes[0].meta.get("warnings")


def _find(fs: F._F2fs, name: bytes) -> dict:
    root = fs.inode(fs.root_ino)
    for cino, _t, nm in fs.listdir(root):
        if nm == name:
            return fs.inode(cino)
    raise AssertionError(name)


def test_compressed_inode_attributes_and_cluster_layout():
    data = _image("lz4")
    fs = F._F2fs(io.BytesIO(data), 0, len(data))
    big = _find(fs, b"big_repeat.bin")
    assert big["compress"] == {"algorithm": 1, "log_cluster": 2, "flag": 0}
    assert big["api"] % 4 == 0 and big["apb"] == 1016  # whole clusters only in the inode and in every address block
    first = next(fs.runs(big, 4))
    assert first[0] == F.COMPRESS_ADDR
    assert _find(fs, b"random_20k.bin")["compress"] is not None


def _patch(data: bytes, at: int, value: bytes) -> bytes:
    return data[:at] + value + data[at + len(value):]


def test_damaged_cluster_is_reported_not_guessed(tmp_path):
    data = _image("lz4")
    fs = F._F2fs(io.BytesIO(data), 0, len(data))
    big = _find(fs, b"big_repeat.bin")
    addrs = [a for a, _ in fs.runs(big, 8) if a not in (0, F.NEW_ADDR, F.COMPRESS_ADDR)]
    bad = bytearray(data)
    at = addrs[0] * F.BLK + 24  # the start of the first compressed stream, past the 24-byte header
    bad[at:at + 40] = b"\xff" * 40  # a token that asks for far more literals than the stream holds
    tree = _scan(tmp_path / "a", bytes(bad))
    warns = tree.nodes[0].meta.get("warnings") or []
    assert any("big_repeat.bin" in w and "truncated" in w for w in warns)
    assert _hashes(tree).get("big_repeat.bin") != SUMS["big_repeat.bin"]
    assert _hashes(tree)["text_40k.txt"] == SUMS["text_40k.txt"]  # the other files are untouched


def test_unknown_algorithm_and_absurd_cluster_length(tmp_path):
    data = _image("lz4")
    fs = F._F2fs(io.BytesIO(data), 0, len(data))
    node = fs.inode(_find(fs, b"text_40k.txt")["nid"])
    inode_at = fs.nat_addr(node["nid"]) * F.BLK
    tree = _scan(tmp_path / "a", _patch(data, inode_at + 392, bytes([9])))  # algorithm 9 does not exist
    assert any("text_40k.txt" in w for w in tree.nodes[0].meta["warnings"])
    assert _hashes(tree).get("text_40k.txt") != SUMS["text_40k.txt"]
    first = [a for a, _ in fs.runs(node, 8) if a not in (0, F.NEW_ADDR, F.COMPRESS_ADDR)][0]
    tree = _scan(tmp_path / "b", _patch(data, first * F.BLK, (1 << 30).to_bytes(4, "little")))  # clen past the blocks
    assert any("text_40k.txt" in w for w in tree.nodes[0].meta["warnings"])


def test_compression_flag_without_attributes_stays_closed(tmp_path):
    data = _image("lz4")
    fs = F._F2fs(io.BytesIO(data), 0, len(data))
    node = _find(fs, b"zeros_64k.bin")
    inode_at = fs.nat_addr(node["nid"]) * F.BLK
    tree = _scan(tmp_path, _patch(data, inode_at + 393, bytes([40])))  # log_cluster_size 40: not a layout
    assert any("zeros_64k.bin" in w for w in tree.nodes[0].meta["warnings"])
