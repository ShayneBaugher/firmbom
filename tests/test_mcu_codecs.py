"""qpress archives and lzf block files (handlers/mcu_codecs.py)."""

from __future__ import annotations

import random
import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.mcu_codecs import Qpress

FIX = Path(__file__).parent / "fixtures" / "codecs"


def scan(tmp_path: Path, data: bytes, name: str):
    img = tmp_path / name
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out = {}
    for n in tree.nodes:
        if n.parent is None or not n.path.startswith(prefix):
            continue
        rel = n.path[len(prefix):]
        out[rel] = ("file", tree.blob_path(n).read_bytes()) if n.kind == "file" else (n.kind, None)
    return tree, out


def warns(tree):
    return [w for n in tree.nodes for w in n.meta.get("warnings", [])]


def test_qpress_real_archive(tmp_path):
    # quicklz.c.qz from the QuickLZ distribution: written by the qpress tool itself
    data = (FIX / "qpress_sample.qpress").read_bytes()
    tree, out = scan(tmp_path, data, "sample.qpress")
    kind, body = out["quicklz.c"]
    assert kind == "file" and len(body) > 5000
    assert body.startswith(b"// Fast data compression library")
    assert b"qlz_decompress" in body
    assert not warns(tree)
    assert next(n for n in tree.nodes if n.parent is None).fmt == "qpress"


def _qpress_stored(files: list[tuple[str, bytes]], chunk: int = 65536) -> bytes:
    """An archive of stored (uncompressed) QuickLZ packets: a different writer than the one that made the fixture."""
    out = bytearray(b"qpress10" + struct.pack("<Q", chunk))
    for name, body in files:
        nb = name.encode()
        out += b"F" + struct.pack("<I", len(nb)) + nb + b"\0"
        for i in range(0, len(body), chunk):
            part = body[i:i + chunk]
            hdr = bytes([0x40 | 0x02 | (3 << 2)]) + struct.pack("<II", 9 + len(part), len(part))
            pkt = hdr + part
            out += b"NEWBNEWB" + bytes(8) + struct.pack("<I", zlib.adler32(pkt)) + pkt
        out += b"ENDSENDS" + bytes(8)
    return bytes(out)


def test_qpress_multi_chunk_stored(tmp_path):
    body = bytes(random.Random(1).getrandbits(8) for _ in range(300))
    data = _qpress_stored([("a.bin", body * 3)], chunk=512)
    tree, out = scan(tmp_path, data, "m.qpress")
    assert out["a.bin"] == ("file", body * 3)


def test_qpress_bad_checksum_is_refused_and_reported(tmp_path):
    data = bytearray(_qpress_stored([("a.bin", b"x" * 100)]))
    data[-30] ^= 0xFF  # inside the packet
    tree, out = scan(tmp_path, bytes(data), "bad.qpress")
    assert out["a.bin"] == ("other", None)          # recorded as damaged, never as an empty or wrong file
    assert any("checksum" in w for w in warns(tree))


def test_qpress_truncated_keeps_what_verified(tmp_path):
    good = _qpress_stored([("a.bin", b"A" * 100), ("b.bin", b"B" * 100)])
    cut = good[: len(good) - 40]
    tree, out = scan(tmp_path, cut, "t.qpress")
    assert out.get("a.bin") == ("file", b"A" * 100)
    assert out.get("b.bin", ("file", b""))[1] != b"B" * 100


def test_qpress_absurd_chunk_size_not_matched():
    h = Qpress()
    import io
    blob = b"qpress10" + struct.pack("<Q", 1 << 40) + b"F" + struct.pack("<I", 1) + b"a\0" + bytes(64)
    assert h.probe(io.BytesIO(blob), 0, len(blob)) is None


def test_qpress_random_after_magic_not_matched():
    h = Qpress()
    import io
    rng = random.Random(3)
    blob = b"qpress10" + bytes(rng.getrandbits(8) for _ in range(200))
    assert h.probe(io.BytesIO(blob), 0, len(blob)) is None


def _lzf_block(raw: bytes) -> bytes:
    # a literal-only LZF stream (control byte n-1 then n bytes), the simplest valid compressed body
    body = b"".join(bytes([len(raw[i:i + 32]) - 1]) + raw[i:i + 32] for i in range(0, len(raw), 32))
    return b"ZV\x00" + struct.pack(">HH", len(body), len(raw)) + body


def test_lzf_blocks(tmp_path):
    raw1 = bytes(range(100))
    raw2 = b"hello " * 10
    stored = b"ZV\x01" + struct.pack(">H", len(raw2)) + raw2
    tree, out = scan(tmp_path, _lzf_block(raw1) + stored, "x.lzf")
    assert out["x"] == ("file", raw1 + raw2)


def test_lzf_wrong_length_not_matched(tmp_path):
    blk = bytearray(_lzf_block(bytes(range(50))))
    blk[5:7] = struct.pack(">H", 49)  # the stated original length no longer matches the decode
    tree, out = scan(tmp_path, bytes(blk), "y.lzf")
    assert next(n for n in tree.nodes if n.parent is None).fmt != "lzf"


def test_lzf_not_found_in_noise(tmp_path):
    rng = random.Random(11)
    blob = bytes(rng.getrandbits(8) for _ in range(5000)) + b"ZV\x01\x00\x03abc" + bytes(rng.getrandbits(8) for _ in range(5000))
    tree, out = scan(tmp_path, blob, "noise.bin")
    assert not any(n.fmt == "lzf" for n in tree.nodes)
