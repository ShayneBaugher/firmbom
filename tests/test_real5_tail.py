"""Round 5, u5/real: a volume that ends a little short of its partition is one file system, not a flash dump."""

from __future__ import annotations

import gzip
import zlib
from pathlib import Path

from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "real5"


def _fat() -> bytes:
    return gzip.decompress((FIX / "fat-with-tail.img.gz").read_bytes())


def _nodes(tmp_path: Path, data: bytes):
    p = tmp_path / "part.img"
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}


def test_fat_volume_with_a_partition_tail_is_opened_in_place(tmp_path: Path):
    data = _fat()
    assert len(data) == 8016 * 1024  # volume 8,192,000 bytes, then 16,384 bytes of alignment padding
    r, nodes = _nodes(tmp_path, data)
    assert "HELLO.TXT" in nodes  # a direct member, not under a carved "@0x0.fat" child
    assert not any("@0x" in p for p in nodes)
    assert not r.tree.stats.limits_hit


def test_a_tail_larger_than_alignment_is_still_carved(tmp_path: Path):
    data = _fat()
    blob = gzip.compress(bytes(range(256)) * 600, mtime=0)
    data = data + b"\0" * 4096 + blob + b"\0" * 64
    # 150 KiB of tail on a 8.2 MB image is more than 1/256 of it: the image is a dump with something after the volume
    data += zlib.compress(b"x")  # keep the tail from being all padding
    data = data + bytes(150 * 1024)
    r, nodes = _nodes(tmp_path, data)
    assert any(n.fmt == "gzip" for n in nodes.values())
