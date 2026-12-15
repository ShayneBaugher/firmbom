"""Helpers for the fs2 fixtures. Big, mostly empty reference images (mkfs.xfs refuses anything under 300 MB) are
committed as ``*.spk.xz``: xz of only the non-zero runs (see tests/fixtures/fs2/README.md). Tests read them through
``SparseImage``, an in-memory seekable view, so nothing 300 MB large is ever written to disk or scanned."""

from __future__ import annotations

import hashlib
import io
import lzma
import struct
from pathlib import Path

FIX = Path(__file__).parent / "fixtures" / "fs2"
BLK = 1024


class SparseImage(io.RawIOBase):
    """Seekable read-only (patchable) image: runs of data, zeros elsewhere, ``size`` bytes long."""

    def __init__(self, size: int, blocks: dict[int, bytearray] | None = None):
        self.size = size
        self.blocks: dict[int, bytearray] = blocks if blocks is not None else {}
        self.pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, pos, whence=0):
        self.pos = pos if whence == 0 else self.pos + pos if whence == 1 else self.size + pos
        return self.pos

    def tell(self):
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        n = max(0, min(n, self.size - self.pos))
        out = bytearray()
        end = self.pos + n
        while self.pos < end:
            b, off = divmod(self.pos, BLK)
            k = min(BLK - off, end - self.pos)
            blk = self.blocks.get(b)
            out += blk[off:off + k] if blk is not None else bytes(k)
            self.pos += k
        return bytes(out)

    def readinto(self, buf):
        data = self.read(len(buf))
        buf[:len(data)] = data
        return len(data)

    def patch(self, offset: int, data: bytes) -> None:
        for i, byte in enumerate(data):
            b, off = divmod(offset + i, BLK)
            self.blocks.setdefault(b, bytearray(BLK))[off] = byte

    def copy(self, size: int | None = None) -> "SparseImage":
        return SparseImage(self.size if size is None else size, {k: bytearray(v) for k, v in self.blocks.items()})


def load(name: str | Path) -> SparseImage:
    src = name if isinstance(name, Path) else FIX / f"{name}.spk.xz"
    raw = lzma.decompress(src.read_bytes())
    assert raw[:4] == b"SPK1"
    total, _bs = struct.unpack_from("<QI", raw, 4)
    img = SparseImage(total)
    pos = 16
    while pos < len(raw):
        off, ln = struct.unpack_from("<QI", raw, pos)
        pos += 12
        data = raw[pos:pos + ln]
        pos += ln
        for i in range(0, ln, BLK):
            chunk = data[i:i + BLK]
            if any(chunk):
                img.blocks[(off + i) // BLK] = bytearray(chunk.ljust(BLK, b"\0"))
    return img


def from_bytes(raw: bytes) -> SparseImage:
    img = SparseImage(len(raw))
    for i in range(0, len(raw), BLK):
        chunk = raw[i:i + BLK]
        if any(chunk):
            img.blocks[i // BLK] = bytearray(chunk.ljust(BLK, b"\0"))
    return img


def load_xz(name: str) -> SparseImage:
    """A small image committed as ``<name>.img.xz`` (whole image, xz), held in memory."""
    return from_bytes(lzma.decompress((FIX / f"{name}.img.xz").read_bytes()))


def manifest(name: str) -> dict[str, tuple[str, str]]:
    out = {}
    for line in (FIX / f"{name}.manifest").read_text(encoding="utf-8").splitlines():
        kind, path, _size, extra = line.split("\t")
        out[path] = (kind, extra)
    return out


def direct(tmp_path: Path, handler, img: SparseImage, monkeypatch, module):
    """Probe and extract ``img`` with one handler (no engine). The handler module's ``open`` is replaced so
    ``open(src, "rb")`` yields the in-memory image. Returns (ctx, {relative path: (kind, sha256 | target | "")})."""
    from firmbom.extract.base import BlobStore, ExtractContext, Limits

    monkeypatch.setattr(module, "open", lambda *a, **k: img.copy(img.size), raising=False)
    ctx = ExtractContext(BlobStore(tmp_path / "bs"), Limits(), tmp_path / "tmp", budget_bytes=256 << 20)
    m = handler.probe(img.copy(img.size), 0, img.size)
    assert m is not None, "probe rejected the image"
    handler.extract(tmp_path / "unused.img", 0, m.length, ctx, m)
    out: dict[str, tuple[str, str]] = {}
    for rel, e in ctx.entries.items():
        if e.kind == "file":
            out[rel] = ("file", e.sha256 or "")
        elif e.kind == "symlink":
            out[rel] = ("symlink", e.target or "")
        else:
            out[rel] = (e.kind, "")
    return ctx, out


def compare(got: dict, want: dict) -> list[str]:
    """Differences between an extraction and a manifest (empty when every entry matches)."""
    bad = []
    for p, (k, extra) in want.items():
        g = got.get(p)
        if g is None:
            bad.append(f"missing {p}")
        elif k in ("file", "symlink") and g != (k, extra):
            bad.append(f"differs {p}")
        elif k not in ("file", "symlink") and g[0] != k:
            bad.append(f"kind {p}")
    return bad


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def test_sparse_image_roundtrip(tmp_path):
    p = tmp_path / "x.spk.xz"
    p.write_bytes(lzma.compress(b"SPK1" + struct.pack("<QI", 5000, 1024) + struct.pack("<QI", 2048, 3) + b"abc"))
    img = load(p)
    data = img.read()
    assert len(data) == 5000 and data[2048:2051] == b"abc" and not any(data[:2048])
    img.patch(10, b"Z")
    img.seek(8)
    assert img.read(4) == b"\0\0Z\0"
