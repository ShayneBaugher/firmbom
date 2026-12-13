"""XAR / flat .pkg and pbzx extraction, built in code."""

import bz2
import gzip
import lzma
import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor


def make_xar(members, toc_extra=""):
    """members: list of (name, bytes|None(dir)|('link', target), encoding)."""
    heap = b""
    files = []
    for i, (name, data, enc) in enumerate(members, 1):
        if data is None:
            files.append(f'<file id="{i}"><name>{name}</name><type>directory</type></file>')
            continue
        if isinstance(data, tuple):
            files.append(f'<file id="{i}"><name>{name}</name><type>symlink</type><link type="symbolic">{data[1]}</link></file>')
            continue
        comp = {"none": data, "gzip": zlib.compress(data), "bzip2": bz2.compress(data),
                "lzma": lzma.compress(data)}[enc]
        style = {"none": "application/octet-stream", "gzip": "application/x-gzip",
                 "bzip2": "application/x-bzip2", "lzma": "application/x-lzma"}[enc]
        files.append(f'<file id="{i}"><name>{name}</name><type>file</type><mode>0644</mode><data>'
                     f'<offset>{len(heap)}</offset><length>{len(comp)}</length><size>{len(data)}</size>'
                     f'<encoding style="{style}"/></data></file>')
        heap += comp
    toc = f'<?xml version="1.0"?><xar><toc>{"".join(files)}{toc_extra}</toc></xar>'.encode()
    ctoc = zlib.compress(toc)
    return struct.pack(">4sHHQQI", b"xar!", 28, 1, len(ctoc), len(toc), 1) + ctoc + heap


def _scan(tmp_path, data, name="a.xar"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(src)
    return tree, {n.path.split(name + "/", 1)[1]: n for n in tree.nodes if name + "/" in n.path}


def _read(tree, n):
    return tree.blob_path(n).read_bytes()


def test_xar_all_encodings_dirs_symlinks(tmp_path):
    big = b"hello xar " * 5000
    data = make_xar([("d", None, ""), ("g.txt", big, "gzip"), ("b.txt", b"bzip" * 100, "bzip2"),
                     ("l.txt", b"lzma!" * 100, "lzma"), ("n.txt", b"plain", "none"), ("s", ("link", "n.txt"), "")])
    tree, nodes = _scan(tmp_path, data)
    assert _read(tree, nodes["g.txt"]) == big
    assert _read(tree, nodes["b.txt"]) == b"bzip" * 100
    assert _read(tree, nodes["l.txt"]) == b"lzma!" * 100
    assert _read(tree, nodes["n.txt"]) == b"plain"
    assert nodes["s"].kind == "symlink"


def test_xar_traversal_name_is_contained(tmp_path):
    tree, nodes = _scan(tmp_path, make_xar([("../../evil", b"x", "none")]))
    assert all(".." not in p for p in nodes)
    assert "evil" in nodes


def test_flat_pkg_metadata_and_payload(tmp_path):
    info = b'<pkg-info identifier="com.acme.tool" version="1.2.3" install-location="/"><payload/></pkg-info>'
    cpio = b"070701" + b"0" * 104 + b"x"  # not a real archive; the member must still come out
    data = make_xar([("PackageInfo", info, "gzip"), ("Payload", gzip.compress(cpio), "none")])
    tree, nodes = _scan(tmp_path, data, "p.pkg")
    assert "Payload" in nodes
    root = [n for n in tree.nodes if n.path.endswith("p.pkg")][0]
    assert root.meta["format_info"]["pkg"][0]["identifier"] == "com.acme.tool"
    assert root.meta["format_info"]["pkg"][0]["version"] == "1.2.3"


def test_pbzx_chunks(tmp_path):
    a, b = b"first chunk " * 1000, b"second chunk raw"
    ca = lzma.compress(a, format=lzma.FORMAT_XZ)
    blob = b"pbzx" + struct.pack(">Q", 1 << 24)
    blob += struct.pack(">QQ", 1 << 24 | len(a), len(ca)) + ca
    blob += struct.pack(">QQ", len(b), len(b)) + b
    src = tmp_path / "Payload"
    src.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(src)
    outs = [n for n in tree.nodes if n.path.endswith("/payload.cpio")]
    assert outs and _read(tree, outs[0]) == a + b


def test_xar_hostile_never_raises(tmp_path):
    import random
    base = make_xar([("a", b"abc" * 3000, "gzip"), ("b", b"z" * 500, "bzip2")])
    rng = random.Random(5)
    for i in range(40):
        d = bytearray(base)
        for _ in range(rng.randint(1, 6)):
            d[rng.randrange(len(d))] = rng.randrange(256)
        p = tmp_path / f"c{i}.xar"
        p.write_bytes(bytes(d))
        tree = Extractor(tmp_path / f"w{i}").scan(p)
        assert not [e for e in tree.stats.errors if not str(e.get("error", "")).startswith(("NotThisFormat", "not "))]
    t, nodes = _scan(tmp_path / "x", base[:60])  # truncated: not claimed, no crash
    assert not [k for k in nodes if k in ("a", "b")]
