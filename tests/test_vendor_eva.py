"""EVA kernel images (the lzma2eva layout): a raw LZMA1 kernel with no end marker behind a 36-byte header, then a
12-byte trailer. The kernel and the filesystem appended after it are invented (Acme) and built at run time."""

from __future__ import annotations

import gzip
import lzma
import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.vendor_images import EvaKernel


def _eva(kernel: bytes, load: int = 0x80208000) -> bytes:
    dic = 1 << 16
    raw = lzma.compress(kernel, format=lzma.FORMAT_RAW,
                        filters=[{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": dic}])
    block = struct.pack("<4I", 0x0201, len(raw), len(kernel), 0x12345678) + bytes([0x5D]) + struct.pack("<I", dic)
    head = struct.pack("<3I", 0xFEED1281, 16 + 8 + len(raw), load) + block + b"\0\0\0"
    assert len(head) == 36
    return head + raw + struct.pack("<3I", 0x9ABCDEF0, 0, load)


def _kernel() -> bytes:
    banner = b"Linux version 4.4.271 (builder@acme) (gcc version 8.4.0 (Acme toolchain)) #1 SMP"
    return b"\x01\x00\x00\xea" + bytes(200) + banner + b"\0" + bytes(range(256)) * 64


def test_eva_header_is_checked():
    img = _eva(_kernel())
    import io
    h = EvaKernel()
    f = io.BytesIO(img)
    m = h.probe(f, 0, len(img))
    assert m is not None and m.length == len(img)
    bad = bytearray(img)
    bad[33] = 1  # padding after the dictionary size must be zero
    assert h.probe(io.BytesIO(bytes(bad)), 0, len(bad)) is None
    assert h.probe(io.BytesIO(img[:-8]), 0, len(img) - 8) is None  # trailer cut off


def test_eva_kernel_is_unpacked_and_what_follows_is_carved(tmp_path: Path):
    kernel = _kernel()
    rng = random.Random(7)
    tail = gzip.compress(bytes(rng.getrandbits(8) for _ in range(16384)), mtime=0)  # larger than a page
    img = tmp_path / "kernel.image"
    img.write_bytes(_eva(kernel) + tail)
    tree = Extractor(tmp_path / "work").scan(img)
    kern = [n for n in tree.nodes if n.path.endswith("/kernel.bin")]
    assert len(kern) == 1 and tree.blob_path(kern[0]).read_bytes() == kernel
    assert any(n.path.endswith(".gzip") for n in tree.nodes), [n.path for n in tree.nodes]
