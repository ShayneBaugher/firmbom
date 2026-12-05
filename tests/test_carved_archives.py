"""Archives carved out of a vendor-wrapped blob are one archive, not one match per member header."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

from firmbom.extract.engine import Extractor

HEADER = b"VENDORHDR" + bytes(range(1, 200)) * 3  # a wrapper that is not a known format


def _zip(members: dict[str, bytes]) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for k, v in members.items():
            z.writestr(k, v)
    return b.getvalue()


def _tar(members: dict[str, bytes]) -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for k, v in members.items():
            ti = tarfile.TarInfo(k)
            ti.size = len(v)
            t.addfile(ti, io.BytesIO(v))
    return b.getvalue()


def _cpio(members: dict[str, bytes]) -> bytes:
    out = b""

    def entry(name: str, data: bytes) -> bytes:
        nb = name.encode() + b"\x00"
        f = [0, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0]
        h = b"070701" + b"".join(b"%08X" % x for x in f)
        h += nb
        h += bytes((-len(h)) % 4)
        h += data
        return h + bytes((-len(h)) % 4)

    for k, v in members.items():
        out += entry(k, v)
    return out + entry("TRAILER!!!", b"")


def _names(tree) -> set[str]:
    return {n.path.split("/", 1)[-1] for n in tree.nodes if n.kind == "file"}


def _scan(tmp_path: Path, payload: bytes):
    src = tmp_path / "fw.bin"
    src.write_bytes(HEADER + payload + bytes(64))
    return Extractor(tmp_path / "w").scan(src)


def test_carved_zip_keeps_every_member(tmp_path: Path):
    tree = _scan(tmp_path, _zip({"a/one.txt": b"1" * 300, "b/two.txt": b"2" * 300, "c/three.txt": b"3" * 300}))
    paths = [n.path for n in tree.nodes if n.kind == "file"]
    for name in ("one.txt", "two.txt", "three.txt"):
        assert any(p.endswith(name) for p in paths), (name, paths)


def test_carved_tar_is_a_single_root(tmp_path: Path):
    tree = _scan(tmp_path, _tar({"etc/hostname": b"box\n" * 50, "usr/lib/x": b"y" * 700, "bin/z": b"z" * 600}))
    roots = [n for n in tree.nodes if n.meta.get("is_root")]
    assert len(roots) == 1, [r.path for r in roots]
    paths = [n.path for n in tree.nodes if n.kind == "file"]
    assert sum(p.endswith(("hostname", "usr/lib/x", "bin/z")) for p in paths) == 3


def test_carved_cpio_is_a_single_root(tmp_path: Path):
    tree = _scan(tmp_path, _cpio({"etc/hostname": b"box\n" * 50, "usr/lib/x": b"y" * 700, "bin/z": b"z" * 600}))
    roots = [n for n in tree.nodes if n.meta.get("is_root")]
    assert len(roots) == 1, [r.path for r in roots]
    paths = [n.path for n in tree.nodes if n.kind == "file"]
    assert sum(p.endswith(("hostname", "usr/lib/x", "bin/z")) for p in paths) == 3
