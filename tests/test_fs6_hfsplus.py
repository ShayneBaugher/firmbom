"""HFS+ extended attributes and resource forks (round 6), on volumes built in code with the helpers of
test_hfsplus.py, plus the macOS-written fixture and the Linux-driver reference image (fixtures/fs6/README.md)."""

import gzip
import hashlib
import json
import lzma
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from test_hfsplus import BS, _btree, _ckey, _file, _fork, _folder

FIX = Path(__file__).parent / "fixtures"


def _akey(fid, name, start=0):
    n = name.encode("utf-16-be")
    body = struct.pack(">HIIH", 0, fid, start, len(name)) + n
    key = struct.pack(">H", len(body)) + body
    return key + (b"\0" if len(key) & 1 else b"")


def _inline(fid, name, value):
    return _akey(fid, name) + struct.pack(">I8xI", 0x10, len(value)) + value


def build(*, truncate_attrs=False):
    """Returns the image and the expected members. Block map: 2 extents tree, 4.. catalog, 14.. attributes tree,
    20 data of a.txt, 21 its resource fork, 22-23 resource fork of c.bin, 30 / 32-33 fork attribute."""
    rsrc_a = b"RSRC-A" * 50
    rsrc_c = bytes(range(256)) * 24  # 6144 bytes, two blocks
    forkval = bytes((i * 7) & 0xFF for i in range(3 * BS - 100))
    blocks = {20: b"data of a\n", 21: rsrc_a, 22: rsrc_c[:BS], 23: rsrc_c[BS:], 25: b"Z" * 10,
              30: forkval[:BS], 32: forkval[BS:2 * BS], 33: forkval[2 * BS:]}
    recs = [(1, "vol", _folder(2)),
            (2, "a.txt", _file(16, 10, [(20, 1)])),
            (2, "dir", _folder(17)),
            (17, "c.bin", _file(18, 0, [])),
            (2, "only_rsrc", _file(19, 0, [])),
            (2, "plain", _file(20, 10, [(25, 1)]))]
    out = []
    for p, n, r in recs:
        r = bytearray(r)
        if n == "a.txt":
            r[168:248] = _fork(len(rsrc_a), [(21, 1)])
        if n == "c.bin":
            r[168:248] = _fork(len(rsrc_c), [(22, 2)])
        if n == "only_rsrc":
            r[168:248] = _fork(len(rsrc_a), [(21, 1)])
        out.append(_ckey(p, n) + bytes(r))
    catalog = _btree([out])
    fork_rec = struct.pack(">II", 0x20, 0) + _fork(len(forkval), [(30, 1)], total=3)
    cont_rec = struct.pack(">II", 0x30, 0) + b"".join(struct.pack(">II", s, c) for s, c in [(32, 2)]).ljust(64, b"\0")
    arecs = [_inline(16, "user.comment", b"first note"), _inline(16, "user.second", b"2"),
             _inline(16, "com.apple.quarantine", b"0083;5f;Acme;"),
             _inline(17, "dir/attr", b"on a directory"), _inline(18, "empty", b""),
             _inline(2, "rootattr", b"root!"),
             _akey(18, "big.fork") + fork_rec, _akey(18, "big.fork", 1) + cont_rec]
    attrs = _btree([arecs])
    total = 40
    img = bytearray(total * BS)
    img[2 * BS:4 * BS] = _btree([[]])
    img[4 * BS:4 * BS + len(catalog)] = catalog
    img[14 * BS:14 * BS + len(attrs)] = attrs
    for b, d in blocks.items():
        img[b * BS:b * BS + len(d)] = d
    vh = bytearray(512)
    vh[:2] = b"H+"
    struct.pack_into(">HI", vh, 2, 4, 0)
    struct.pack_into(">II", vh, 32, 4, 2)
    struct.pack_into(">II", vh, 40, BS, total)
    vh[112:192] = _fork(BS, [(1, 1)])
    vh[192:272] = _fork(2 * BS, [(2, 2)])
    vh[272:352] = _fork(len(catalog), [(4, len(catalog) // BS)])
    vh[352:432] = _fork(len(attrs), [(14, len(attrs) // BS)])
    img[1024:1536] = vh
    expect = {"a.txt": b"data of a\n", "a.txt#rsrc": rsrc_a, "a.txt#xattr/user.comment": b"first note",
              "a.txt#xattr/user.second": b"2", "a.txt#xattr/com.apple.quarantine": b"0083;5f;Acme;",
              "dir#xattr/dir_attr": b"on a directory", "dir/c.bin#rsrc": rsrc_c, "dir/c.bin#xattr/empty": b"",
              "dir/c.bin#xattr/big.fork": forkval, "only_rsrc#rsrc": rsrc_a, "#xattr/rootattr": b"root!",
              "plain": b"Z" * 10}
    if truncate_attrs:
        img[14 * BS + BS:14 * BS + 2 * BS] = b"\xff" * BS
    return bytes(img), expect


def _members(tmp_path, data):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / "v.img"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    return tree, {n.path.split("v.img/", 1)[1]: n for n in tree.nodes if "v.img/" in n.path}


def test_xattrs_and_resource_forks(tmp_path):
    img, expect = build()
    tree, nodes = _members(tmp_path, img)
    for path, want in expect.items():
        assert path in nodes, (path, sorted(nodes))
        assert tree.blob_path(nodes[path]).read_bytes() == want or (not want and nodes[path].kind == "file"), path
    assert "plain#rsrc" not in nodes and "plain#xattr" not in nodes
    assert not any("decmpfs" in p for p in nodes)


def test_damaged_attributes_tree_keeps_the_files(tmp_path):
    img, expect = build()
    x = bytearray(img)
    x[14 * BS + BS + 8] = 0x7F  # the leaf node's kind byte
    tree, nodes = _members(tmp_path, bytes(x))
    assert tree.blob_path(nodes["a.txt"]).read_bytes() == b"data of a\n"
    assert "a.txt#rsrc" in nodes


def test_absurd_resource_fork_is_bounded(tmp_path):
    img, _ = build()
    x = bytearray(img)
    # catalog record of a.txt: rewrite its resource fork logical size to 2^60
    at = bytes(x).index(_fork(300, [(21, 1)]))
    struct.pack_into(">Q", x, at, 1 << 60)
    tree, nodes = _members(tmp_path, bytes(x))
    assert tree.blob_path(nodes["a.txt"]).read_bytes() == b"data of a\n"
    assert "dir/c.bin#rsrc" in nodes
    big = nodes.get("a.txt#rsrc")
    assert big is None or big.size <= 1 << 30 or "too-large" in str(big)


MACOS = FIX / "disks" / "hfsplus.raw.gz"


def test_macos_written_volume_resource_fork(tmp_path):
    """The volume was written by macOS and holds a file with only a resource fork."""
    p = tmp_path / "m.img"
    p.write_bytes(gzip.decompress(MACOS.read_bytes()))
    tree = Extractor(tmp_path / "w").scan(p)
    rs = [n for n in tree.nodes if n.path.endswith("#rsrc")]
    assert rs, [n.path for n in tree.nodes]
    for n in rs:
        assert len(tree.blob_path(n).read_bytes()) == n.size > 0


REF = FIX / "fs6" / "hfsx.img.xz"
MANIFEST = FIX / "fs6" / "hfsx.manifest.json"


@pytest.mark.skipif(not REF.exists(), reason="reference image not built")
def test_linux_driver_reference_image(tmp_path):
    want = json.loads(MANIFEST.read_text())
    p = tmp_path / "ref.img"
    p.write_bytes(lzma.decompress(REF.read_bytes()))
    tree = Extractor(tmp_path / "w").scan(p)
    got = {n.path.split("ref.img/", 1)[1]: hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
           for n in tree.nodes if "ref.img/" in n.path and n.kind == "file"}
    for k, h in want.items():
        assert got.get(k) == h, k
