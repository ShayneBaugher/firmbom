"""Archives behind a long unknown header: a ZIP found from its end record (``salvage/endrecord.py``) and a magicless v7 tar found
by its header checksum (``salvage/zeroprobe.py``)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import random
import struct
import zipfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "eng3" / "unblob"
EXPECTED = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))


def scan_bytes(tmp: Path, data: bytes, name: str = "in.bin"):
    src = tmp / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / name).write_bytes(data)
    return Extractor(tmp / "work", isolate=False).scan(src / name)


def header(n: int, seed: int = 1) -> bytes:
    rnd = random.Random(seed)
    return bytes(rnd.randrange(256) for _ in range(n))


def make_zip(files: dict[str, bytes], compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", compress) as z:
        for k, v in files.items():
            z.writestr(k, v)
    return bio.getvalue()


def file_hashes(tree) -> set[str]:
    return {n.sha256 for n in tree.nodes if n.kind == "file" and n.sha256}


def test_unblob_zip64_behind_1024_bytes_is_one_archive(tmp_path):
    tree = scan_bytes(tmp_path, (FIX / "colors_garbage.zip").read_bytes(), "colors_garbage.zip")
    zips = [n for n in tree.nodes if n.fmt == "zip"]
    assert len(zips) == 1 and zips[0].meta["offset"] == 1024 and zips[0].size == 457
    assert not zips[0].meta.get("warnings")
    for rel, sha in EXPECTED["colors_garbage.zip"].items():
        assert sha in file_hashes(tree), rel
    assert tree.nodes[0].meta["gaps"] == [(0, 1024)] or tree.nodes[0].meta["gaps"] == [[0, 1024]]


@pytest.mark.parametrize("hdr", [64, 700, 1024, 4096, 9000])
def test_zip_behind_header_of_any_length(tmp_path, hdr):
    files = {f"dir/file{i}.txt": (f"member {i} ".encode()) * (30 + i) for i in range(5)}
    data = header(hdr) + make_zip(files)
    tree = scan_bytes(tmp_path, data)
    zips = [n for n in tree.nodes if n.fmt == "zip"]
    assert len(zips) == 1 and zips[0].meta["offset"] == hdr
    for v in files.values():
        assert hashlib.sha256(v).hexdigest() in file_hashes(tree)


def test_zip_whose_first_local_magic_lies_inside_the_header(tmp_path):
    """The header holds a stray ``PK 03 04``: the zip starts where its directory says, not at the first magic."""
    files = {"a.txt": b"alpha " * 100, "b.txt": b"beta " * 100}
    hdr = header(800, 5)[:300] + b"PK\x03\x04" + header(800, 6)[:496]
    tree = scan_bytes(tmp_path, hdr + make_zip(files))
    zips = [n for n in tree.nodes if n.fmt == "zip" and n.meta.get("offset") == 800]
    assert zips
    for v in files.values():
        assert hashlib.sha256(v).hexdigest() in file_hashes(tree)


def test_zip_with_trailing_padding(tmp_path):
    files = {"x.bin": os.urandom(3000)}
    tree = scan_bytes(tmp_path, header(1024) + make_zip(files) + b"\xff" * 300)
    assert any(n.fmt == "zip" and n.meta.get("offset") == 1024 for n in tree.nodes)
    assert hashlib.sha256(files["x.bin"]).hexdigest() in file_hashes(tree)


def test_inconsistent_end_record_is_not_taken_as_a_start(tmp_path):
    z = bytearray(make_zip({"a.txt": b"data " * 200}))
    i = z.rfind(b"PK\x05\x06")
    struct.pack_into("<I", z, i + 16, struct.unpack_from("<I", z, i + 16)[0] + 7)  # central directory offset moved
    tree = scan_bytes(tmp_path, header(1024) + bytes(z))
    assert not any(n.meta.get("salvage", {}).get("method") == "end_record" for n in tree.nodes)
    assert not any(n.meta.get("offset", 0) < 0 for n in tree.nodes)


def test_zip64_record_and_locator_must_agree(tmp_path):
    z = bytearray((FIX / "colors_garbage.zip").read_bytes())
    loc = z.rfind(b"PK\x06\x07")
    struct.pack_into("<Q", z, loc + 8, struct.unpack_from("<Q", z, loc + 8)[0] + 1)  # locator names another record offset
    tree = scan_bytes(tmp_path, bytes(z))
    assert not any(n.fmt == "zip" and n.size == 457 for n in tree.nodes)


def test_noise_with_a_fake_end_record_is_not_an_archive(tmp_path):
    rnd = random.Random(4)
    fake = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 3, 3, 500, 100, 0)
    blob = bytes(rnd.randrange(256) for _ in range(5000)) + fake
    tree = scan_bytes(tmp_path, blob)
    assert not any(n.fmt == "zip" for n in tree.nodes)


# ---------------------------------------------------------------------------------------------------- v7 tar
def v7_tar(files: dict[str, bytes]) -> bytes:
    out = b""
    for name, data in files.items():
        h = bytearray(512)
        h[:len(name)] = name.encode()
        h[100:108] = b"0000644\x00"
        h[108:116] = b"0000000\x00"
        h[116:124] = b"0000000\x00"
        h[124:136] = f"{len(data):011o}\x00".encode()
        h[136:148] = b"00000000000\x00"
        h[148:156] = b"        "
        h[156] = ord("0")
        h[148:156] = f"{sum(h):06o}\x00 ".encode()
        out += bytes(h) + data + bytes(-len(data) % 512)
    return out + bytes(1024)


@pytest.mark.parametrize("hdr", [512, 1024, 4096, 8192, 1040])
def test_v7_tar_behind_a_header_is_found_by_its_checksum(tmp_path, hdr):
    files = {"etc/hostname": b"acme-gw\n", "etc/motd": b"welcome " * 80}
    tree = scan_bytes(tmp_path, header(hdr, 3) + v7_tar(files))
    tars = [n for n in tree.nodes if n.fmt == "tar"]
    assert len(tars) == 1 and tars[0].meta["offset"] == hdr
    for v in files.values():
        assert hashlib.sha256(v).hexdigest() in file_hashes(tree)


def test_v7_tar_at_offset_zero_still_works(tmp_path):
    files = {"a": b"one\n", "b": b"two " * 200}
    tree = scan_bytes(tmp_path, v7_tar(files))
    assert tree.nodes[0].fmt == "tar"


def test_noise_and_text_are_not_tar(tmp_path):
    for seed in range(5):
        tree = scan_bytes(tmp_path / f"n{seed}", header(70000, seed))
        assert not any(n.fmt == "tar" for n in tree.nodes)
    text = b"".join(b"line %d of a log file with some words in it\n" % i for i in range(3000))
    tree = scan_bytes(tmp_path / "t", header(1024) + text)
    assert not any(n.fmt == "tar" for n in tree.nodes)
