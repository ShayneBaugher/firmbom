"""casync archives (.catar): tree, symlink and file contents checked against the tree casync was run on."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_catar as cc

FIX = Path(__file__).parent / "fixtures" / "arc" / "delta"


def scan(tmp: Path, data: bytes):
    p = tmp / "x.catar"
    p.write_bytes(data)
    return Extractor(tmp / "w").scan(p)


def test_tree_and_hashes(tmp_path):
    tree = scan(tmp_path, (FIX / "acme.catar").read_bytes())
    nodes = {n.path: n for n in tree.nodes}
    assert nodes["x.catar"].fmt == "casync-catar"
    assert nodes["x.catar/hello.txt"].sha256 == "a116a322179f8c7ed0aa2de5c90b7e16a3eff8397c7d9eeb8d106c249ccfd976"
    assert nodes["x.catar/sub/blob.bin"].sha256 == "1333fecd12640fb14a1602358f3e1ac54f39104ceed8f73e44b2e51d36dd337b"
    assert nodes["x.catar/link"].kind == "symlink"
    assert hashlib.sha256(bytes(range(256)) * 30).hexdigest() == nodes["x.catar/sub/blob.bin"].sha256


def test_truncated_never_crashes(tmp_path):
    d = (FIX / "acme.catar").read_bytes()
    for cut in (200, 4000, len(d) - 30):
        sub = tmp_path / f"c{cut}"
        sub.mkdir()
        tree = scan(sub, d[:cut])
        root = tree.nodes[0]
        assert root.fmt == "casync-catar" and root.meta.get("warnings"), (cut, root.fmt)


def test_bad_goodbye_tail_is_a_warning(tmp_path):
    d = bytearray((FIX / "acme.catar").read_bytes())
    d[-1] ^= 0xFF
    tree = scan(tmp_path, bytes(d))
    assert any("catar damaged" in w for w in tree.nodes[0].meta.get("warnings", []))


def test_unordered_names_rejected(tmp_path):
    d = (FIX / "acme.catar").read_bytes()
    i = d.index(b"hello.txt\x00")
    swapped = d[:i] + b"zello.txt\x00" + d[i + 10:]  # sorts after "link": order violated
    tree = scan(tmp_path, swapped)
    assert any("unordered" in w for w in tree.nodes[0].meta.get("warnings", []))


def test_absurd_sizes_do_not_crash(tmp_path):
    d = bytearray((FIX / "acme.catar").read_bytes())
    d[64:72] = struct.pack("<Q", 1 << 60)
    scan(tmp_path, bytes(d))


def test_random_body_after_the_magic_yields_nothing(tmp_path):
    import random
    r = random.Random(2)
    blob = struct.pack("<QQ", 64, cc.ENTRY) + bytes(r.getrandbits(8) for _ in range(3000))
    tree = scan(tmp_path, blob)
    assert not [n for n in tree.nodes if n.kind == "file" and n.parent is not None and n.fmt == "casync-catar"]
    assert len([n for n in tree.nodes if n.kind in ("file", "dir") and n.parent is not None]) == 0


def test_huge_mode_field_is_not_an_exception(tmp_path):
    d = bytearray((FIX / "acme.catar").read_bytes())
    d[32 + 8 + 8 + 8 - 8 + 8:32 + 8 + 8 + 8 - 8 + 16] = b"\xff" * 8  # ENTRY.mode (offset 24) = 2**64 - 1
    d[24:32] = b"\xff" * 8
    scan(tmp_path, bytes(d))
    from firmbom.extract.engine import Extractor  # noqa: F401 - the probe must also tolerate it
    import io
    assert cc.Catar().probe(io.BytesIO(bytes(d)), 0, len(d)) is None
