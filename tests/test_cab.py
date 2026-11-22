"""Microsoft Cabinet extraction (stored and MSZIP folders)."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor


def make_cab(files: dict[str, bytes], mszip: bool = True, comp_type: int | None = None) -> bytes:
    stream = b"".join(files.values())
    blocks, history = [], b""
    for i in range(0, max(len(stream), 1), 32768):
        chunk = stream[i:i + 32768]
        if mszip:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=history) if history else zlib.compressobj(9, zlib.DEFLATED, -15)
            data = b"CK" + c.compress(chunk) + c.flush()
            history = (history + chunk)[-32768:]
        else:
            data = chunk
        blocks.append(struct.pack("<IHH", 0, len(data), len(chunk)) + data)
    cffiles = b""
    off = 0
    for name, data in files.items():
        cffiles += struct.pack("<IIHHHH", len(data), off, 0, 0x5A21, 0, 0x20) + name.encode() + b"\x00"
        off += len(data)
    coff_files = 36 + 8
    data_start = coff_files + len(cffiles)
    body = b"".join(blocks)
    total = data_start + len(body)
    comp = comp_type if comp_type is not None else (1 if mszip else 0)
    hdr = b"MSCF" + struct.pack("<IIIII", 0, total, 0, coff_files, 0) + struct.pack("<BBHHHHH", 3, 1, 1, len(files), 0, 0, 0)
    folder = struct.pack("<IHH", data_start, len(blocks), comp)
    return hdr + folder + cffiles + body


def _files(tmp_path: Path, data: bytes) -> dict[str, bytes]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / "pkg.cab"
    src.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(src)
    return {n.path.split("pkg.cab/", 1)[1]: tree.blob_path(n).read_bytes() for n in tree.nodes
            if n.kind == "file" and "pkg.cab/" in n.path and n.sha256}


def test_mszip_multi_block(tmp_path: Path):
    big = b"".join(b"acme record %06d\n" % i for i in range(9000))  # several 32 KiB blocks
    got = _files(tmp_path, make_cab({"Windows\\acmesvc.exe": b"MZ" + bytes(300), "readme.txt": big}))
    assert got["Windows/acmesvc.exe"] == b"MZ" + bytes(300) and got["readme.txt"] == big


def test_stored_and_unsupported(tmp_path: Path):
    assert _files(tmp_path / "a", make_cab({"a.bin": bytes(range(256))}, mszip=False))["a.bin"] == bytes(range(256))
    src = tmp_path / "b" / "pkg.cab"
    src.parent.mkdir()
    src.write_bytes(make_cab({"x.dll": b"MZ" * 100}, mszip=False, comp_type=3))
    tree = Extractor(tmp_path / "b" / "w").scan(src)
    assert any(n.path.endswith("/x.dll") and n.kind == "other" for n in tree.nodes)


def test_damaged_cab_never_raises(tmp_path: Path):
    import random

    base = make_cab({"readme.txt": b"hello " * 20000})
    rng = random.Random(3)
    for i in range(60):
        d = bytearray(base)
        for _ in range(rng.randint(1, 8)):
            d[rng.randrange(len(d))] = rng.randrange(256)
        src = tmp_path / f"c{i}.cab"
        src.write_bytes(bytes(d))
        tree = Extractor(tmp_path / f"w{i}").scan(src)
        assert not [e for e in tree.stats.errors if not str(e.get("error", "")).startswith(("NotThisFormat", "not "))]