"""PKCS#7 DOCSIS code-file envelope and Broadcom ProgramStore images, built in code."""

from __future__ import annotations

import lzma
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.cable_modem import OID_DATA, OID_SIGNED, Pkcs7Envelope, ProgramStore

from test_build_paths import _tar


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _t(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def _p7(content: bytes, indefinite: bool = False, detached: bool = False) -> bytes:
    if indefinite:
        octets = b"\x24\x80" + b"".join(_t(4, content[i:i + 100]) for i in range(0, len(content), 100)) + b"\0\0"
    else:
        octets = _t(4, content)
    encap = _t(0x30, OID_DATA + (b"" if detached else _t(0xA0, octets)))
    signed = _t(0x30, _t(2, b"\x01") + _t(0x31, b"") + encap + _t(0xA0, b"CERTS") + _t(0x31, b"SIGNERS"))
    return _t(0x30, OID_SIGNED + _t(0xA0, signed))


def _ps(payload: bytes, comp: int = 0, sig: int = 0x3350, name: str = "cm.bin") -> bytes:
    hdr = bytearray(92)
    struct.pack_into(">HHHHIII", hdr, 0, sig, comp, 1, 2, 1600000000, 92 + len(payload), 0x80004000)
    hdr[20:20 + len(name)] = name.encode()
    struct.pack_into(">I", hdr, 88, zlib.crc32(payload) & 0xFFFFFFFF)
    return bytes(hdr) + payload


def _inner(tmp: Path) -> bytes:
    p = tmp / "in.tar"
    _tar(p, {"/etc/os-release": b"ID=cmos\nVERSION_ID=3\n"})
    return p.read_bytes()


@pytest.mark.parametrize("indef", [False, True])
def test_pkcs7_envelope_content_extracted(tmp_path: Path, indef: bool):
    inner = _inner(tmp_path)
    blob = _p7(inner, indefinite=indef) + b"trailer"
    img = tmp_path / "fw.bin"
    img.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(img)
    files = [n for n in tree.nodes if n.kind == "file"]
    assert any(n.path.endswith("content.bin") for n in files)
    assert any(n.path.endswith("os-release") for n in files)


def test_detached_pkcs7_is_not_matched(tmp_path: Path):
    blob = _p7(b"x" * 200, detached=True)
    p = tmp_path / "CERT.RSA"
    p.write_bytes(blob)
    with open(p, "rb") as f:
        assert Pkcs7Envelope().probe(f, 0, len(blob)) is None


def test_programstore_uncompressed_and_lzma(tmp_path: Path):
    inner = _inner(tmp_path)
    for comp, payload in ((0, inner), (5, lzma.compress(inner, format=lzma.FORMAT_ALONE))):
        blob = _ps(payload, comp)
        p = tmp_path / f"ps{comp}.bin"
        p.write_bytes(blob)
        h = ProgramStore()
        with open(p, "rb") as f:
            m = h.probe(f, 0, len(blob))
        assert m is not None and m.length == len(blob)
        ctx = ExtractContext(BlobStore(tmp_path / f"bs{comp}"), Limits(), tmp_path)
        h.extract(p, 0, m.length, ctx, m)
        assert ctx.entries["image.bin"].size == len(inner)
        assert ctx.meta["data_crc_ok"] and ctx.meta["image_name"] == "cm.bin" and ctx.meta["version"] == "1.2"


def test_programstore_unsupported_compression_is_reported(tmp_path: Path):
    blob = _ps(b"\x01" * 300, 4)
    p = tmp_path / "ps4.bin"
    p.write_bytes(blob)
    h = ProgramStore()
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(blob))
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    assert "payload.nrv2b" in ctx.entries and any("nrv2b" in w for w in ctx.warnings)


def test_pkcs7_wrapped_programstore_chain(tmp_path: Path):
    inner = _inner(tmp_path)
    blob = _p7(_ps(inner, 0), indefinite=True)
    img = tmp_path / "docsis.bin"
    img.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(img)
    assert any(n.path.endswith("os-release") for n in tree.nodes if n.kind == "file")


def test_hostile_inputs(tmp_path: Path):
    h, e = ProgramStore(), Pkcs7Envelope()
    good = _ps(b"p" * 200, 0)
    bad = [good[:60], bytes(good[:12]) + struct.pack(">I", 0xFFFFFFF0) + good[16:],
           bytes(good[:20]) + b"\xff" * 10 + good[30:], _ps(b"p" * 100, 9), _ps(b"p" * 100, 0x0100 | 9)]
    for i, b in enumerate(bad):
        p = tmp_path / f"b{i}"
        p.write_bytes(b)
        with open(p, "rb") as f:
            assert h.probe(f, 0, len(b)) is None
    p7 = _p7(b"z" * 200)
    for b in (p7[:30], p7[:-5], b"\x30\x80" + OID_SIGNED + b"\xa0\x80" * 40, p7[:4] + b"\xff" * 20):
        p = tmp_path / "e"
        p.write_bytes(b)
        with open(p, "rb") as f:
            assert e.probe(f, 0, len(b)) is None
    # a truncated LZMA payload with a good header must not raise from extract
    blob = _ps(lzma.compress(b"a" * 5000, format=lzma.FORMAT_ALONE)[:30], 5)
    p = tmp_path / "t"
    p.write_bytes(blob)
    with open(p, "rb") as f:
        m = h.probe(f, 0, len(blob))
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path)
    h.extract(p, 0, m.length, ctx, m)
    assert "payload.lzma" in ctx.entries
