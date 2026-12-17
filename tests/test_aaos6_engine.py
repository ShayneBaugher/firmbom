"""Round 6, u6/aaos: a volume followed by a large tail, and a vbmeta image that holds no member."""

from __future__ import annotations

import gzip
import hashlib
import struct
from pathlib import Path

from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "aaos6"


def _ext2() -> bytes:
    return gzip.decompress((FIX / "ext2-512k.img.gz").read_bytes())


def _nodes(tmp_path: Path, data: bytes, name: str = "part.img"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}


def _verity_like(n_blocks: int) -> bytes:
    """A hash tree: sha256 digests, nothing in it that is a format."""
    return b"".join(hashlib.sha256(b"block%d" % i).digest() for i in range(n_blocks * 128))


def test_ext2_with_a_hash_tree_tail_is_opened_in_place_and_the_tail_is_carved(tmp_path: Path):
    volume = _ext2()
    blob = gzip.compress(b"acme firmware\n" * 400, mtime=0)
    data = volume + _verity_like(8) + blob + bytes(64)
    r, nodes = _nodes(tmp_path, data)
    root = r.tree.nodes[0]
    assert root.fmt == "ext2" and root.extracted
    assert "hello.txt" in nodes  # a direct member: not under a carved "@0x0.ext2" child
    assert not any("@0x0." in p for p in nodes)
    carved = [n for n in nodes.values() if n.fmt == "gzip"]
    assert len(carved) == 1 and carved[0].meta["offset"] == len(volume) + 8 * 4096
    assert not r.tree.stats.limits_hit
    # the tail is a recorded gap, not a silent one
    assert root.meta.get("gaps")


def test_ext2_with_a_tail_of_noise_spends_no_probes_on_the_volume(tmp_path: Path):
    volume = _ext2()
    data = volume + _verity_like(16)
    r, nodes = _nodes(tmp_path, data)
    assert r.tree.nodes[0].fmt == "ext2" and "hello.txt" in nodes
    assert not r.tree.stats.limits_hit and not r.tree.stats.carve_failures


def _vbmeta_without_key() -> bytes:
    """A vbmeta image of algorithm NONE: header, no signature, no key, no descriptors."""
    head = bytearray(256)
    head[:4] = b"AVB0"
    struct.pack_into(">IIQQI", head, 4, 1, 0, 0, 0, 0)  # version 1.0, auth size 0, aux size 0, algorithm NONE
    return bytes(head)


def test_vbmeta_without_a_key_is_opened_empty_not_reported_as_yielding_nothing(tmp_path: Path):
    r, _nodes_ = _nodes(tmp_path, _vbmeta_without_key(), "vbmeta.img")
    root = r.tree.nodes[0]
    assert root.fmt == "avb-vbmeta" and root.extracted
    assert root.meta["format_info"]["opened_empty"] is True
    assert not root.meta.get("warnings")
    assert not r.tree.stats.unextracted_containers
