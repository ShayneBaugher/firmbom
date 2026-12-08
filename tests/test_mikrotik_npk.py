"""MikroTik .npk packages: the package header and container chain, the zlib file container (30-byte object headers)
and the squashfs container. Everything is invented (Acme) and built at run time."""

from __future__ import annotations

import io
import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.mikrotik_npk import NPK_MAGIC, Npk


def _obj(name: bytes, data: bytes, mode: int = 0o100755) -> bytes:
    head = struct.pack("<H6sIIIIIH", mode, b"\0" * 6, 0x66A0DB79, 0x070F6603, 0x66A0D9C5, 0, len(data), len(name))
    assert len(head) == 30
    return head + name + data


def _container(ctype: int, payload: bytes) -> bytes:
    return struct.pack("<HI", ctype, len(payload)) + payload


def _npk(containers: list[bytes]) -> bytes:
    body = b"".join(containers)
    return struct.pack("<II", NPK_MAGIC, len(body)) + body


def _squash_payload() -> bytes:
    # a stand-in payload: only the superblock magic matters to this handler
    return b"hsqs" + bytes(4092)


def _file_container() -> bytes:
    objs = [
        _obj(b"bin/acme-tool", b"\x7fELF" + b"Acme tool body " * 40, 0o100755),
        _obj(b"etc", b"", 0o040755),
        _obj(b"etc/acme.conf", b"name=acme\n", 0o100644),
        _obj(b"etc/link", b"../bin/acme-tool", 0o120777),
    ]
    return zlib.compress(b"".join(objs), 6)


def _package() -> bytes:
    # the squashfs container sits on the 0x1000 boundary, as in the public packages
    head = [
        _container(1, b"acme-system\0" + bytes(24)),
        _container(16, b"arm\0" + bytes(4)),
        _container(24, b"stable\0" + bytes(4)),
        _container(2, b"Acme main package\0"),
        _container(21, b""),  # an empty image entry (seen in RouterOS 6 packages) must not hide the real one
        _container(4, _file_container()),
    ]
    used = 8 + sum(len(c) for c in head)
    pad = (0x1000 - (used + 6)) % 0x1000
    head.append(_container(0, bytes(pad)))  # a null block up to the boundary
    head.append(_container(21, _squash_payload()))
    return _npk(head)


def test_probe_checks_header_and_first_container():
    img = _package()
    h = Npk()
    f = io.BytesIO(img)
    m = h.probe(f, 0, len(img))
    assert m is not None and m.length == len(img)
    assert h.probe(io.BytesIO(img[:-16]), 0, len(img) - 16) is None  # the package is cut short
    bad = bytearray(img)
    bad[0] ^= 0x01
    assert h.probe(io.BytesIO(bytes(bad)), 0, len(bad)) is None


def test_npk_objects_and_squashfs_are_emitted(tmp_path: Path):
    img = tmp_path / "acme.npk"
    img.write_bytes(_package())
    tree = Extractor(tmp_path / "work").scan(img)
    paths = [n.path for n in tree.nodes]
    files = {n.path.rsplit("/npk-files/", 1)[-1]: n for n in tree.nodes if "/npk-files/" in n.path}
    assert "bin/acme-tool" in files, paths
    assert tree.blob_path(files["etc/acme.conf"]).read_bytes() == b"name=acme\n"
    assert any(p.endswith("/squashfs.img") for p in paths), paths
    tool = tree.blob_path(files["bin/acme-tool"]).read_bytes()
    assert tool.startswith(b"\x7fELF") and len(tool) == 4 + 15 * 40
