"""lzop header flags, per lzop's conf.h and read_header: F_H_FILTER (0x800) is a 4-byte filter number right after
the flags; F_H_EXTRA_FIELD (0x40) is an extra field (length, data, checksum) after the header checksum."""

from __future__ import annotations

import struct

import pytest

from firmbom.extract import base
from firmbom.extract.handlers.compression import _lzop_unfilter
from firmbom.extract.registry import by_name

DATA = bytes((i * 37 + (i >> 3)) & 0xFF for i in range(300))


def _header(flags: int, filt: int | None = None, extra: bytes | None = None, xlen: int | None = None) -> bytes:
    head = b"\x89LZO\x00\r\n\x1a\n"
    head += struct.pack(">HHH", 0x1030, 0x2060, 0x0940)  # version, library version, version needed
    head += bytes([1, 5])  # method, level
    head += struct.pack(">I", flags)
    if filt is not None:
        head += struct.pack(">I", filt)
    head += struct.pack(">III", 0o100644, 0, 0)  # mode, mtime low, mtime high
    head += b"\x05acme1"  # name
    head += struct.pack(">I", 0x12345678)  # header checksum (not verified)
    if extra is not None:
        head += struct.pack(">I", len(extra) if xlen is None else xlen) + extra + struct.pack(">I", 0)
    return head


def _stored(payload: bytes) -> bytes:
    """One stored block (compressed length == uncompressed length), then the end marker."""
    return struct.pack(">II", len(payload), len(payload)) + payload + struct.pack(">I", 0)


def _extract(tmp_path, blob: bytes) -> bytes:
    src = tmp_path / "acme.lzo"
    src.write_bytes(blob)
    store = base.BlobStore(tmp_path / "store")
    ctx = base.ExtractContext(store, base.Limits(), tmp_path / "work")
    h = by_name("lzop")
    h.extract(src, 0, src.stat().st_size, ctx, h.match(0, None))
    files = [e for e in ctx.entries.values() if e.kind == "file"]
    assert len(files) == 1
    return store.path(files[0].sha256).read_bytes()


def _sub(data: bytes, n: int) -> bytes:
    """lzop's compress-side filter (t_sub1 / t_sub): each byte minus the input byte n before it."""
    if n >= 2 and len(data) <= n:
        return data
    return bytes((data[i] - (data[i - n] if i >= n else 0)) & 0xFF for i in range(len(data)))


def test_plain_stream(tmp_path):
    assert _extract(tmp_path, _header(0) + _stored(DATA)) == DATA


def test_extra_field_flag_is_0x40_and_is_skipped(tmp_path):
    assert _extract(tmp_path, _header(0x40, extra=b"acme-extra") + _stored(DATA)) == DATA


@pytest.mark.parametrize("n", [1, 3, 16])
def test_filter_word_is_read_after_the_flags_and_undone(tmp_path, n):
    assert _extract(tmp_path, _header(0x800, filt=n) + _stored(_sub(DATA, n))) == DATA


def test_filter_and_extra_field_together(tmp_path):
    blob = _header(0x800 | 0x40, filt=2, extra=b"x" * 7) + _stored(_sub(DATA, 2))
    assert _extract(tmp_path, blob) == DATA


def test_filter_number_beyond_16_is_refused(tmp_path):
    with pytest.raises(base.NotThisFormat, match="filter"):
        _extract(tmp_path, _header(0x800, filt=17) + _stored(DATA))


def test_huge_extra_field_length_is_not_allocated(tmp_path):
    # a damaged 32-bit length: skipped by seeking, the stream simply ends
    assert _extract(tmp_path, _header(0x40, extra=b"", xlen=0xFFFFFFF0) + _stored(DATA)) == b""


def test_unfilter_matches_lzop_t_add_on_short_blocks():
    assert _lzop_unfilter(b"\x01\x02", 2) == b"\x01\x02"  # t_add leaves a block of at most n bytes
    assert _lzop_unfilter(b"\x01", 1) == b"\x01"
    assert _lzop_unfilter(b"\xff\x02", 1) == b"\xff\x01"
