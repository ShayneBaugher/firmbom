"""coreboot CBFS (handlers/mcu_cbfs.py) against images written by coreboot's own cbfstool."""

from __future__ import annotations

import hashlib
import io
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import mcu_cbfs

FIX = Path(__file__).parent / "fixtures" / "mcu" / "cbfs"
STAGE = "fallback/ramstage"
STAGE_SIZE = 3150312  # "decompressed" column of `cbfstool print` (loaded segments and zero fill)


def expected() -> dict[str, str]:
    out = {}
    for line in (FIX / "files.sha256.txt").read_text().splitlines():
        digest, name = line.split(None, 1)
        out[name.strip().lstrip("./")] = digest
    return out


def scan(tmp_path: Path, data: bytes):
    p = tmp_path / "flash.rom"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    files = {}
    for n in tree.nodes:
        if n.kind == "file" and "/" in n.path:
            rel = n.path.split("/", 1)[1]
            if rel.startswith("@") and ".cbfs/" in rel:  # carved from inside a larger image
                rel = rel.split(".cbfs/", 1)[1]
            if not rel.startswith("@") or "/" in rel:
                files[rel] = tree.blob_path(n)
    return tree, files


@pytest.mark.parametrize("name", ["cbfs_x86.rom", "cbfs_arm.rom"])
def test_cbfstool_images(tmp_path, name):
    tree, files = scan(tmp_path, (FIX / name).read_bytes())
    got = {rel: hashlib.sha256(p.read_bytes()).hexdigest() for rel, p in files.items() if rel != STAGE}
    assert got == expected()
    assert len(files[STAGE].read_bytes()) == STAGE_SIZE


def test_x86_master_header_and_metadata(tmp_path):
    tree, _ = scan(tmp_path, (FIX / "cbfs_x86.rom").read_bytes())
    node = next(n for n in tree.nodes if n.fmt == "cbfs")
    hdr = node.meta["format_info"]["master_header"]
    assert (hdr["version"], hdr["rom_size"], hdr["architecture"]) == ("1112", 0x20000, "x86")
    notes = next(n for n in tree.nodes if n.path.endswith("fallback/notes"))
    assert notes.meta["hash"] == "ok"


def test_hash_attribute_is_checked(tmp_path):
    data = bytearray((FIX / "cbfs_x86.rom").read_bytes())
    at = bytes(data).find(b"fallback/notes")
    # the file's data follows its header; flip a byte of "coreboot fixture notes"
    i = bytes(data).find(b"coreboot fixture notes")
    assert i > at > 0
    data[i] ^= 1
    tree, files = scan(tmp_path, bytes(data))
    assert "fallback/notes" in files
    warns = [w for n in tree.nodes for w in n.meta.get("warnings", [])]
    assert any("recorded hash" in w for w in warns)


def test_a_damaged_lzma_file_is_kept_aside_not_returned_as_content(tmp_path):
    data = bytearray((FIX / "cbfs_arm.rom").read_bytes())
    # corrupt the middle of logo.bin's LZMA stream; position found through the library's own parse
    with open(FIX / "cbfs_arm.rom", "rb") as f:
        e = next(x for x in mcu_cbfs.walk(f, 0, len(data)) if x.name == "logo.bin")
    for k in range(20, 80):
        data[e.pos + e.offset + k] ^= 0x5A
    tree, files = scan(tmp_path, bytes(data))
    assert "logo.bin" not in files
    assert "logo.bin.compressed" in files
    assert files["logo.bin.compressed"].stat().st_size == e.length


def test_a_cbfs_in_the_middle_of_a_larger_flash_is_found(tmp_path):
    rom = (FIX / "cbfs_arm.rom").read_bytes()
    flash = b"\xff" * 0x1000 + b"\x00" * 0x2000 + rom + b"\xff" * 0x1000
    tree, files = scan(tmp_path, flash)
    got = {rel: hashlib.sha256(p.read_bytes()).hexdigest() for rel, p in files.items() if rel != STAGE}
    assert got == expected()


def test_junk_after_magic_is_not_cbfs():
    blob = b"LARCHIVE" + struct.pack(">IIII", 10, 0x50, 0, 1) + b"\0" * 64
    assert mcu_cbfs.Cbfs().probe(io.BytesIO(blob), 0, len(blob)) is None
    huge = b"LARCHIVE" + struct.pack(">IIII", 1 << 30, 0x50, 0, 32) + b"name\0" + b"\0" * 64
    assert mcu_cbfs.Cbfs().probe(io.BytesIO(huge), 0, len(huge)) is None


def test_path_traversal_names_are_refused(tmp_path):
    name = b"../../evil\0"
    off = 24 + len(name)
    body = b"data"
    ent = b"LARCHIVE" + struct.pack(">IIII", len(body), 0x50, 0, off) + name + body
    ent += b"\xff" * (-len(ent) % 64)
    tree, files = scan(tmp_path, ent + ent[:0] + b"\xff" * 128)
    assert not any(".." in rel for rel in files)
