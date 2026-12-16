"""Seeds built here rather than captured from the tests: formats whose test images are too large to fuzz.

    python -m bench.fuzzall.seedbuild            # writes tests/fixtures/hard/seeds/<handler>/*.bin[.gz]

Each builder returns the bytes of one valid, small image. The builders reuse the test suites' own image builders (the
tests directory must be importable: ``PYTHONPATH=src;tests;.``) with the layout constants shrunk."""

from __future__ import annotations

import gzip
import sys
from pathlib import Path


def f2fs() -> bytes:
    """test_f2fs's builder with the checkpoint, NAT and main areas packed close together (about 300 KB, not 19 MB)."""
    import test_f2fs as T

    saved = (T.LBPS, T.BPS, T.CP_BLK, T.NAT_BLK, T.MAIN_BLK)
    try:
        T.LBPS, T.BPS, T.CP_BLK, T.NAT_BLK, T.MAIN_BLK = 3, 8, 8, 32, 64
        b = T.F2fsBuilder()
        T.basic(b)
        img = b.finish()
    finally:
        T.LBPS, T.BPS, T.CP_BLK, T.NAT_BLK, T.MAIN_BLK = saved
    end = len(img.rstrip(b"\0"))
    return img[: (end + T.BLK - 1) // T.BLK * T.BLK]


def _rar_sfx(rar_name: str) -> bytes:
    """A 4 KiB executable-looking stub (``MZ`` header, no payload) followed by a committed RAR fixture."""
    from .driver import F

    rar = (F.FIXTURES / "rar" / rar_name).read_bytes()
    stub = bytearray(4096)
    stub[:2] = b"MZ"
    stub[0x3C:0x40] = (0x80).to_bytes(4, "little")
    return bytes(stub) + rar


def rar_sfx() -> bytes:
    return _rar_sfx("test_read_format_rar5_multiple_files.rar")


def _u16(s: str) -> bytes:
    raw = s.encode("utf-16-le")
    return len(raw).to_bytes(4, "little") + raw


def inno() -> bytes:
    """A synthetic Inno Setup 6.2.2 installer (no compiler exists off Windows): a PE whose RCDATA 11111 resource is the
    loader table, a setup header of ten strings, the counts, a two-record file table, the data-entry block and one
    zlib chunk holding both files. Built from the layout the handler documents; it exercises every stage of the
    reader, it is not a product of the real compiler."""
    import struct
    import zlib

    files = [("a.txt", b"hello inno\n"), ("b.bin", bytes(range(200)))]
    blob = b"".join(d for _n, d in files)
    strings = ["Acme App", "Acme App 1.2", "{acme-app-id}", "(c) Acme", "Acme Ltd", "https://acme.example",
               "https://acme.example/support", "https://acme.example/updates", "", "1.2.0"]
    b1 = b"".join(_u16(s) for s in strings) + b"\xff\xff\xff\xff"
    counts = [0] * 7 + [len(files), len(files)] + [0] * 8
    b1 += struct.pack("<17I", *counts)
    for i, (name, _d) in enumerate(files):
        b1 += _u16("src\\" + name) + _u16("{app}\\" + name) + b"\0" * 32 + struct.pack("<I", i) + b"\0" * 32
    rec = lambda off, d: (struct.pack("<IIIQQQ", 0, 0, 0, off, len(d), len(blob)) + zlib.crc32(d).to_bytes(4, "little")
                          + b"\0" * 16 + b"\0\0")  # noqa: E731
    b2 = b"".join(rec(sum(len(x[1]) for x in files[:i]), d) for i, (_n, d) in enumerate(files))

    def block(payload: bytes, comp: int) -> bytes:
        sub = b"".join(zlib.crc32(payload[i:i + 4096]).to_bytes(4, "little") + payload[i:i + 4096]
                       for i in range(0, len(payload), 4096))
        return struct.pack("<II", zlib.crc32(sub), len(sub)) + bytes([comp]) + sub

    stamp = b"Inno Setup Setup Data (6.2.2) (u)".ljust(64, b"\0")
    setup0 = stamp + block(zlib.compress(b1), 1) + block(b2, 0)
    setup1 = b"zlb\x1a" + zlib.compress(blob)
    hdr_off = 0x400
    data_off = hdr_off + len(setup0)
    loader = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a" + struct.pack("<IIIIIII", 1, data_off + len(setup1), 0, 0, 0, hdr_off, data_off)
    loader = loader.ljust(48, b"\0")
    rs = bytearray(0x200)
    struct.pack_into("<IIHHHH", rs, 0, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rs, 16, 10, 0x80000018)
    struct.pack_into("<IIHHHH", rs, 0x18, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rs, 0x28, 11111, 0x80000030)
    struct.pack_into("<IIHHHH", rs, 0x30, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", rs, 0x40, 0, 0x48)
    struct.pack_into("<IIII", rs, 0x48, 0x1060, len(loader), 0, 0)
    rs[0x60:0x60 + len(loader)] = loader
    pe = bytearray(0x200)
    pe[:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x40)
    pe[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", pe, 0x44, 0x14C, 1, 0, 0, 0, 224, 0x102)
    struct.pack_into("<H", pe, 0x58, 0x10B)
    struct.pack_into("<I", pe, 0x58 + 60, 0x200)
    struct.pack_into("<I", pe, 0x58 + 92, 16)
    struct.pack_into("<II", pe, 0x58 + 96 + 16, 0x1000, 0x200)
    struct.pack_into("<8sIIIIIIHHI", pe, 0x138,b".rsrc", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x40000040)
    return bytes(pe) + bytes(rs) + setup0 + setup1


BUILDERS = {"f2fs": f2fs, "rar-sfx": rar_sfx, "inno": inno}


def main() -> int:
    from .driver import SEED_FIXTURES

    for name, fn in sorted(BUILDERS.items()):
        data = fn()
        out = SEED_FIXTURES / name
        for old in out.glob("*") if out.is_dir() else []:
            old.unlink()
        out.mkdir(parents=True, exist_ok=True)
        if len(data) <= 64 << 10:
            (out / "built.bin").write_bytes(data)
        else:
            (out / "built.bin.gz").write_bytes(gzip.compress(data, 9, mtime=0))
        print(f"{name}: {len(data)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
