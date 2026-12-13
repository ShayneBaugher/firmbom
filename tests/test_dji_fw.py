"""DJI xV4 packages and IM*H modules, built in code."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.dji_fw import DjiImah, DjiXv4

from test_build_paths import _tar


def _xv4(mods: list[tuple[int, int, bytes]], ts: int = 1_500_000_000) -> bytes:
    n = len(mods)
    hend = 64 + 52 * n + 2
    head = struct.pack("<IHHI", 0x12345678, 1, hend, ts) + b"DJI".ljust(16, b"\0") + b"WM220".ljust(16, b"\0")
    head += struct.pack("<H", n) + struct.pack("<ii", 0x01020003 ^ 0x5127A564 ^ ts, 0) + bytes(10)
    pos, ents, data = hend, b"", b""
    for target, spc, blob in mods:
        ents += struct.pack("<BBHIIII", target, spc, 0, 0x01020304, pos + len(data), len(blob), len(blob)) \
            + hashlib.md5(blob).digest() + hashlib.md5(blob).digest()
        data += blob
    return head + ents + b"\0\0" + data


def _imah(chunks: list[tuple[str, bytes, int]], name: str = "wm220_0801", version: int = 0x01000203) -> bytes:
    hsz = 192 + 32 * len(chunks)
    sig = bytes(256)
    payload, ch = b"", b""
    for cid, blob, attr in chunks:
        ch += struct.pack("<4sIIIQ8x", cid.encode(), len(payload), len(blob), attr, 0x8000000)
        payload += blob
    total = hsz + len(sig) + len(payload)
    h = bytearray(192)
    h[:4] = b"IM*H"
    struct.pack_into("<II", h, 4, 2, total)
    struct.pack_into("<4I", h, 16, hsz, len(sig), len(payload), total)
    h[40:44], h[44:48] = b"RKFW", b"PRAK"
    h[64:64 + len(name)] = name.encode()
    h[96:100] = b"0801"
    struct.pack_into("<I", h, 100, version)
    struct.pack_into("<I", h, 156, len(chunks))
    return bytes(h) + ch + sig + payload


def _inner(tmp: Path) -> bytes:
    p = tmp / "in.tar"
    _tar(p, {"/etc/os-release": b"ID=djios\nVERSION_ID=4\n"})
    return p.read_bytes()


def test_xv4_package_modules_and_encryption(tmp_path: Path):
    inner = _inner(tmp_path)
    blob = _xv4([(0x01, 0x00, inner), (0x02, 0x10, b"\x99" * 300), (0x03, 0, b"")])
    p = tmp_path / "fw.bin"
    p.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(p)
    paths = [n.path for n in tree.nodes if n.kind == "file"]
    assert any(x.endswith("os-release") for x in paths), paths
    h = DjiXv4()
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(blob))
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    assert ctx.meta["model"] == "WM220" and ctx.meta["firmware_version"] == "1.2.3"
    enc = [e for e in ctx.entries.values() if e.meta.get("encrypted")]
    assert len(enc) == 1 and any("encrypted" in w for w in ctx.warnings)


def test_imah_chunks_and_encrypted_flag(tmp_path: Path):
    inner = _inner(tmp_path)
    blob = _imah([("RFS0", inner, 1), ("KRNL", b"\xaa" * 500, 0)])
    p = tmp_path / "m.sig"
    p.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(p)
    assert any(n.path.endswith("os-release") for n in tree.nodes if n.kind == "file")
    h = DjiImah()
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(blob))
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    assert ctx.meta["module_name"] == "wm220_0801" and ctx.meta["version"] == "1.0.515"
    assert ctx.entries["1-KRNL.bin"].meta["encrypted"] and not ctx.entries["0-RFS0.bin"].meta["encrypted"]


@pytest.mark.parametrize("which", ["xv4", "imah"])
def test_hostile(tmp_path: Path, which: str):
    good = _xv4([(1, 0, b"a" * 100)]) if which == "xv4" else _imah([("RFS0", b"a" * 100, 1)])
    h = DjiXv4() if which == "xv4" else DjiImah()
    muts = [good[:40], good[:70]]
    for off in ((0, 44, 6) if which == "xv4" else (16, 20, 24, 28, 156)):
        b = bytearray(good)
        b[off:off + 4] = b"\xff\xff\xff\xff"
        muts.append(bytes(b))
    if which == "xv4":  # a module that points outside the package
        b = bytearray(good)
        struct.pack_into("<I", b, 64 + 8, 0x7FFFFFF0)
        muts.append(bytes(b))
    else:  # a chunk that points outside the payload
        b = bytearray(good)
        struct.pack_into("<I", b, 192 + 4, 0x7FFFFFF0)
        muts.append(bytes(b))
    for i, b in enumerate(muts):
        p = tmp_path / f"h{i}"
        p.write_bytes(b)
        with open(p, "rb") as f:
            assert h.probe(f, 0, len(b)) is None
