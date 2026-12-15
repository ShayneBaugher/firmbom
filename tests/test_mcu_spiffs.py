"""SPIFFS (handlers/mcu_spiffs.py): images made by mkspiffs (which links the reference spiffs library) and by ESP-IDF's
spiffsgen.py, with the file hashes taken from mkspiffs' own unpack of the image."""

from __future__ import annotations

import hashlib
import io
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import mcu_spiffs

FIX = Path(__file__).parent / "fixtures" / "mcu" / "spiffs"


def expected() -> dict[str, str]:
    out = {}
    for line in (FIX / "mkspiffs_p256_b4096.sha256.txt").read_text().splitlines():
        digest, name = line.split(None, 1)
        out[name.strip().lstrip("./")] = digest
    return out


def extract(tmp_path: Path, data: bytes, prefix: str = ""):
    ctx = ExtractContext(BlobStore(tmp_path / "blobs"), Limits(), tmp_path)
    lay = mcu_spiffs.detect(data)
    assert lay is not None
    mcu_spiffs.read_files(data, lay, ctx, prefix)
    files = {rel: ctx.store.path(e.sha256).read_bytes() for rel, e in ctx.entries.items() if e.kind == "file"}
    return lay, files, ctx


@pytest.mark.parametrize("name,page,block,name_len,meta", [
    ("mkspiffs_p256_b4096.bin", 256, 4096, 32, 0),
    ("mkspiffs_p256_b8192.bin", 256, 8192, 32, 0),
    ("mkspiffs_p512_b8192.bin", 512, 8192, 32, 0),
    ("spiffsgen_default.bin", 256, 4096, 32, 4),
    ("spiffsgen_p256_b4096_nomagic.bin", 256, 4096, 64, 0),
])
def test_images_of_two_writers_match_the_reference_unpack(tmp_path, name, page, block, name_len, meta):
    data = (FIX / name).read_bytes()
    lay, files, ctx = extract(tmp_path, data)
    assert (lay.geo.page, lay.geo.block, lay.name_len, lay.meta_len) == (page, block, name_len, meta)
    got = {rel: hashlib.sha256(b).hexdigest() for rel, b in files.items()}
    assert got == expected()
    assert not ctx.warnings


def test_probe_reports_geometry_and_length():
    data = (FIX / "mkspiffs_p256_b4096.bin").read_bytes()
    m = mcu_spiffs.Spiffs().probe(io.BytesIO(data), 0, len(data))
    assert m is not None and m.length == len(data) and m.info["spiffs_page_size"] == 256


def test_random_and_erased_data_are_not_spiffs():
    rng = random.Random(4)
    blob = bytes(rng.getrandbits(8) for _ in range(65536))
    assert mcu_spiffs.detect(blob) is None
    assert mcu_spiffs.detect(b"\xff" * 65536) is None
    assert mcu_spiffs.detect(bytes(65536)) is None


def test_one_flipped_header_byte_loses_only_its_file(tmp_path):
    data = bytearray((FIX / "mkspiffs_p256_b4096.bin").read_bytes())
    lay = mcu_spiffs.detect(bytes(data))
    g = lay.geo
    # corrupt the object id of the page holding big.dat's second data page
    idx, dat = mcu_spiffs._index_maps(bytes(data), g)
    victim = None
    for (oid, span), pix in dat.items():
        if span == 1:
            victim = pix
            break
    assert victim is not None
    data[victim * g.page] ^= 0x55
    lay2, files, ctx = extract(tmp_path, bytes(data))
    assert any("recovered" in w or "missing" in w for w in ctx.warnings) or len(files) < 6
    exp = expected()
    for rel, b in files.items():
        if hashlib.sha256(b).hexdigest() != exp[rel]:
            assert any(rel in w for w in ctx.warnings)  # a short file is reported, never silently passed on


def test_truncated_image_is_refused_or_partial(tmp_path):
    data = (FIX / "mkspiffs_p256_b4096.bin").read_bytes()[:-4096]
    lay = mcu_spiffs.detect(data)
    if lay is not None:
        _, files, ctx = extract(tmp_path, data)
        exp = expected()
        for rel, b in files.items():
            assert hashlib.sha256(b).hexdigest() == exp[rel] or any(rel in w for w in ctx.warnings)


def test_absurd_file_size_is_reported(tmp_path):
    data = bytearray((FIX / "mkspiffs_p256_b4096.bin").read_bytes())
    lay = mcu_spiffs.detect(bytes(data))
    idx, _dat = mcu_spiffs._index_maps(bytes(data), lay.geo)
    pix = next(p for (oid, span), p in idx.items() if span == 0)
    struct.pack_into("<I", data, pix * lay.geo.page + 8, 0x7FFFFFF0)
    _, files, ctx = extract(tmp_path, bytes(data))
    assert any("exceeds" in w for w in ctx.warnings)


def test_esp_partition_with_spiffs_is_opened(tmp_path):
    img = (FIX / "mkspiffs_p256_b4096.bin").read_bytes()
    table = bytearray(b"\xff" * 0x1000)

    def entry(i, ptype, sub, off, size, label):
        table[i * 32:(i + 1) * 32] = b"\xaa\x50" + bytes([ptype, sub]) + struct.pack("<II", off, size) \
            + label.ljust(16, b"\0") + bytes(4)
    entry(0, 0, 0, 0x10000, 0x10000, b"factory")
    entry(1, 1, 0x82, 0x20000, len(img), b"storage")
    flash = bytearray(b"\xff" * 0x8000) + bytes(table)
    flash += b"\xff" * (0x10000 - len(flash))
    flash += b"\xe9" + b"\x00" * 0xFFFF
    flash += img
    p = tmp_path / "flash.bin"
    p.write_bytes(bytes(flash))
    tree = Extractor(tmp_path / "w").scan(p)
    got = {n.path.split("storage.files/", 1)[1]: hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
           for n in tree.nodes if n.kind == "file" and "storage.files/" in n.path}
    assert got == expected()
