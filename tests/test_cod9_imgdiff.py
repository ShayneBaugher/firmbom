"""imgdiff apply (codecs/imgdiff.py) and the standalone-patch handler, against patches written by AOSP imgdiff.

Fixtures (tests/fixtures/cod9/README.md) were written by AOSP's own imgdiff; the expected new images were rebuilt by AOSP's
own ApplyImagePatch (equal to the committed *_new files).
"""

from __future__ import annotations

import io
import struct
from pathlib import Path

import pytest
from test_cod_support import scan_bytes

from firmbom.extract.codecs import CodecError, imgdiff
from firmbom.extract.handlers import cod9_imgdiff as H

FIX = Path(__file__).parent / "fixtures" / "cod9" / "imgdiff"


def rd(n: str) -> bytes:
    return (FIX / n).read_bytes()


def test_image_mode_patch_rebuilds_exactly():
    chunks = imgdiff.parse(rd("img.patch"))
    assert [c.kind for c in chunks] == [0, 2, 0, 2, 3]
    assert imgdiff.apply(rd("img.patch"), rd("img_old.bin")) == rd("img_new.bin")


def test_zip_mode_patch_rebuilds_exactly():
    chunks = imgdiff.parse(rd("zip.patch"))
    assert sum(c.kind == imgdiff.DEFLATE for c in chunks) == 6
    assert imgdiff.apply(rd("zip.patch"), rd("zip_old.zip")) == rd("zip_new.zip")


def test_wrong_or_short_old_image_is_refused():
    with pytest.raises(CodecError):
        imgdiff.apply(rd("zip.patch"), rd("zip_old.zip")[:1000])
    with pytest.raises(CodecError):  # a source that inflates to another size
        imgdiff.apply(rd("zip.patch"), rd("img_old.bin")[:100000])
    old = bytearray(rd("zip_old.zip"))
    old[23407 + 10:23407 + 14] = b"\xff\xff\xff\xff"  # damage a deflate source
    with pytest.raises(CodecError):
        imgdiff.apply(rd("zip.patch"), bytes(old))


def test_hostile_tables_are_refused():
    good = rd("zip.patch")
    for cut in (0, 11, 20, 100, 1000):
        with pytest.raises(CodecError):
            imgdiff.parse(good[:cut])
    bad = bytearray(good)
    struct.pack_into("<I", bad, 8, 1 << 30)
    with pytest.raises(CodecError):
        imgdiff.parse(bytes(bad))
    bad = bytearray(good)
    struct.pack_into("<q", bad, 12 + 8 + 42 + 4 + 16, 3)  # a patch offset inside the table
    with pytest.raises(CodecError):
        imgdiff.parse(bytes(bad))
    bad = bytearray(rd("r.patch"))
    struct.pack_into("<i", bad, 16, 0x7FFFFFFF)  # a raw length past the end
    with pytest.raises(CodecError):
        imgdiff.parse(bytes(bad))
    # absurd deflate parameters and sizes are refused, not allocated
    bad = bytearray(rd("zip.patch"))
    off = 12 + 8 + 42  # the first chunk is a raw one of 42 bytes (type + length + data); the next record follows
    assert struct.unpack_from("<I", bad, off)[0] == 2
    struct.pack_into("<q", bad, off + 4 + 24, 1 << 62)
    with pytest.raises(Exception):
        imgdiff.apply(bytes(bad), rd("zip_old.zip"), 1 << 20)


def test_standalone_handler_opens_raw_only_patch(tmp_path):
    data = rd("r.patch")
    m = H.Cod9Imgdiff().probe(io.BytesIO(data), 0, len(data))
    assert m is not None and m.info["chunks"] == 1
    tree = scan_bytes(tmp_path, "r.patch", data)
    files = {n.path.rsplit("/", 1)[-1]: n for n in tree.nodes if n.kind == "file"}
    assert "image.bin" in files
    import hashlib
    assert files["image.bin"].sha256 == hashlib.sha256(rd("r_new.bin")).hexdigest()


def test_patch_that_needs_an_old_image_is_left_to_the_named_handler(tmp_path):
    for n in ("img.patch", "zip.patch"):
        data = rd(n)
        assert H.Cod9Imgdiff().probe(io.BytesIO(data), 0, len(data)) is None
    tree = scan_bytes(tmp_path, "img.patch", rd("img.patch"))
    assert tree.nodes[0].fmt == "imgdiff"
    assert any("not applied" in w for w in tree.nodes[0].meta["warnings"])


def test_noise_is_not_an_imgdiff_patch():
    noise = b"IMGDIFF2" + bytes(range(256)) * 8
    assert H.Cod9Imgdiff().probe(io.BytesIO(noise), 0, len(noise)) is None
