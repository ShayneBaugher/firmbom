"""CHD v5 hard-disk images made by MAME's chdman 0.264 (``chdman createhd``) from a 12 MiB ext4, with each codec on its
own, three codecs together (hunks pick the best, so the map mixes codec indexes) and the default codec set (which
contains flac, named but not read): the raw disk rebuilt must equal the source (sha256), and the SHA-1 in the header
must verify where chdman wrote one."""

from __future__ import annotations

import io
import lzma
import random
import struct

import pytest

from firmbom.extract.handlers import disk_chd as C
from test_fs_sparse import FIX, SparseImage, direct, from_bytes

SHA = (FIX / "disk.raw.sha256").read_text().split()[0]


def chd(name):
    return from_bytes(lzma.decompress((FIX / f"chd-{name}.chd.xz").read_bytes()))


def run(tmp_path, monkeypatch, img):
    return direct(tmp_path, C.Chd(), img, monkeypatch, C)


@pytest.mark.parametrize("name,codecs", [("none", []), ("zlib", ["zlib"]), ("lzma", ["lzma"]), ("huff", ["huff"]),
                                         ("multi", ["lzma", "zlib", "huff"])])
def test_chd_rebuilds_the_source_disk(name, codecs, tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, chd(name))
    assert got["disk.raw"] == ("file", SHA) and not ctx.warnings
    assert ctx.meta["chd"]["codecs"] == codecs and ctx.meta["chd"]["hunk_size"] == 4096
    assert ctx.meta["chd"]["sha1_verified"] is (name != "none")  # chdman leaves the SHA-1 empty when uncompressed


def test_chd_multi_codec_map_really_mixes_codecs():
    img = chd("multi")
    img.seek(0)
    raw = img.read(img.size)
    f = io.BytesIO(raw)
    h = C.header(f, 0, len(raw))
    kinds = {t for t, _o, _l in C.read_map(f, 0, len(raw), h)}
    assert len(kinds & {0, 1, 2}) >= 2


def test_chd_default_codecs_with_flac_are_named_not_read(tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, chd("default"))
    assert got == {"chd-volume": ("other", "")} and any("flac" in w for w in ctx.warnings)
    assert ctx.meta["chd"]["virtual_size"] == 12 << 20


def first_hunk(img):
    img.seek(0)
    raw = img.read(img.size)
    f = io.BytesIO(raw)
    h = C.header(f, 0, len(raw))
    return h, C.read_map(f, 0, len(raw), h)


def test_chd_damaged_hunk_is_zeroed_and_reported(tmp_path, monkeypatch):
    img = chd("zlib")
    _h, m = first_hunk(img)
    img.patch(m[0][1] + 3, b"\xFF\xFF\xFF\xFF")
    ctx, got = run(tmp_path, monkeypatch, img)
    assert any("could not be decoded" in w for w in ctx.warnings) and got["disk.raw"][1] != SHA


def test_chd_hunks_beyond_the_file_are_zeroed_and_reported(tmp_path, monkeypatch):
    img = chd("lzma")
    h, m = first_hunk(img)
    stored = [o for t, o, _ln in m if t == 0]
    cut = stored[len(stored) // 2]  # hunk data from here to the map is blanked; the map itself stays
    ctx, got = run(tmp_path, monkeypatch, shrink(img, m, cut))
    assert any("could not be decoded" in w for w in ctx.warnings) and got["disk.raw"][1] != SHA


def shrink(img, m, cut):
    """Zero the file from ``cut`` up to the map so that hunks there fail to decode (the map itself is intact)."""
    h, _ = first_hunk(img)
    img.patch(cut, bytes(h["map"] - cut))
    return img


def test_chd_truncated_file_loses_its_map_and_is_not_opened():
    img = chd("lzma")
    assert C.Chd().probe(img.copy(img.size // 2), 0, img.size // 2) is None


def test_chd_absurd_header_values_and_random_data_are_rejected():
    for off, val, fmt in ((12, 6, ">I"), (8, 100, ">I"), (56, 3, ">I"), (32, 0, ">Q"), (40, 1 << 40, ">Q")):
        bad = chd("lzma")
        bad.patch(off, struct.pack(fmt, val))
        assert C.Chd().probe(bad, 0, bad.size) is None, (off, val)
    rnd = random.Random(8)
    data = C.MAGIC + struct.pack(">II", 124, 5) + bytes(rnd.getrandbits(8) for _ in range(5000))
    s = SparseImage(len(data))
    s.patch(0, data)
    assert C.Chd().probe(s, 0, len(data)) is None


def test_chd_map_with_cut_off_huffman_stream_is_rejected():
    img = chd("lzma")
    h, _ = first_hunk(img)
    img.patch(h["map"], struct.pack(">I", 3))  # compressed map length 3
    img.seek(0)
    raw = img.read(img.size)
    f = io.BytesIO(raw)
    with pytest.raises(Exception) as ex:
        C.read_map(f, 0, len(raw), C.header(f, 0, len(raw)))
    assert type(ex.value).__name__ == "NotThisFormat"