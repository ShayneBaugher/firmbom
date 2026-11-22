"""LittleFS v2 reader, against images built here from the on-disk spec (littlefs SPEC.md)."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from firmbom.extract.handlers.littlefs import apply_tags, parse_metadata_block
from firmbom.scan import scan

BS = 512


class _Block:
    def __init__(self, rev: int):
        self.buf = bytearray(struct.pack("<I", rev))
        self.ptag = 0xFFFFFFFF
        self.start = 0

    def tag(self, typ: int, tid: int, data: bytes = b"", size: int | None = None):
        size = len(data) if size is None else size
        t = (typ << 20) | (tid << 10) | size
        self.buf += struct.pack(">I", t ^ self.ptag) + data
        self.ptag = t

    def commit(self, torn: bool = False):
        t = (0x500 << 20) | (0x3FF << 10) | 4
        self.buf += struct.pack(">I", t ^ self.ptag)
        crc = zlib.crc32(bytes(self.buf[self.start:])) ^ 0xFFFFFFFF  # init 0xFFFFFFFF, no final XOR
        self.buf += struct.pack("<I", crc ^ (1 if torn else 0))
        self.ptag = t  # chunk bit 0 of the CRC type is 0: no flip
        self.start = len(self.buf)

    def bytes(self) -> bytes:
        return bytes(self.buf).ljust(BS, b"\xff")


BIG = bytes((i * 7) & 0xFF for i in range(1500))


def _image() -> bytes:
    blocks = [b"\xff" * BS for _ in range(16)]
    sb = _Block(1)
    sb.tag(0x0FF, 0, b"littlefs")
    sb.tag(0x201, 0, struct.pack("<IIIIII", 0x00020000, BS, 16, 255, 0x7FFFFFFF, 1022))
    sb.tag(0x001, 1, b"boot.py")
    sb.tag(0x201, 1, b"print('hi')\n")
    sb.tag(0x002, 2, b"lib")
    sb.tag(0x200, 2, struct.pack("<II", 2, 3))
    sb.tag(0x001, 3, b"big.bin")
    sb.tag(0x202, 3, struct.pack("<II", 6, len(BIG)))
    sb.commit()
    # a later commit inserts "a.txt" at id 1, shifting the rest
    sb.tag(0x401, 1)
    sb.tag(0x001, 1, b"a.txt")
    sb.tag(0x201, 1, b"alpha")
    sb.commit()
    # a torn commit (bad CRC) must be ignored
    sb.tag(0x4FF, 1)
    sb.commit(torn=True)
    blocks[0] = sb.bytes()
    sub = _Block(1)
    sub.tag(0x001, 0, b"mod.py")
    sub.tag(0x201, 0, b"X = 1\n")
    sub.commit()
    blocks[2] = sub.bytes()
    # CTZ list: block 4 = data[0:512], 5 = [ptr 4] + data[512:1020], 6 = [ptr 5, ptr 4] + data[1020:1500]
    blocks[4] = BIG[:512]
    blocks[5] = (struct.pack("<I", 4) + BIG[512:1020]).ljust(BS, b"\xff")
    blocks[6] = (struct.pack("<II", 5, 4) + BIG[1020:]).ljust(BS, b"\xff")
    return b"".join(blocks)


def test_metadata_block_and_splices():
    rev, tags = parse_metadata_block(_image()[:BS])
    assert rev == 1
    entries, _tails = apply_tags(tags)
    names = [e.get(0x001) or e.get(0x002) or e.get(0x0FF) for e in entries]
    assert names == [b"littlefs", b"a.txt", b"boot.py", b"lib", b"big.bin"]  # torn delete not applied
    assert parse_metadata_block(b"\xff" * BS) is None


def test_littlefs_image_extracts(tmp_path: Path):
    p = tmp_path / "vfs.bin"
    p.write_bytes(b"\x00" * 0x1000 + _image())  # carved at a block-aligned offset inside a dump
    r = scan(p, tmp_path / "w", isolate=False)
    files = {n.path.split("littlefs/", 1)[1]: n for n in r.tree.nodes if "littlefs/" in n.path and n.kind == "file"}
    assert set(files) == {"a.txt", "boot.py", "lib/mod.py", "big.bin"}, sorted(files)
    blob = lambda n: r.tree.blob_path(n).read_bytes()  # noqa: E731
    assert blob(files["boot.py"]) == b"print('hi')\n"
    assert blob(files["lib/mod.py"]) == b"X = 1\n"
    assert blob(files["big.bin"]) == BIG
