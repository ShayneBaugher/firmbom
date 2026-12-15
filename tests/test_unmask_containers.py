"""Containers that carving alone did not open (held-out set 2): a script with an appended tar, an ELF inside a
vendor wrapper, a body XORed with a repeating key, DrayTek LZ4 chunk streams and PFS tables, Zigbee OTA files with
a Silicon Labs EBL inside. Every fixture is built at run time from invented content."""

from __future__ import annotations

import gzip
import io
import random
import struct
import tarfile
from pathlib import Path

import pytest

from firmbom.extract import unmask
from firmbom.extract.engine import Extractor


def _tar(files: dict[str, bytes]) -> bytes:
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return bio.getvalue()


def _noise(n: int, seed: int = 1) -> bytes:
    return random.Random(seed).randbytes(n)


def _scan(tmp_path: Path, name: str, data: bytes):
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def _paths(tree) -> list[str]:
    return [n.path for n in tree.nodes]


def test_script_with_appended_tar(tmp_path):
    script = b"#!/bin/sh\nversion=1.0\necho installing\nexit 0;\n"
    payload = _tar({"kernel.img": _noise(70_000), "acme.conf": b"name=acme\n"})
    tree = _scan(tmp_path, "fw.img", script + payload)
    paths = _paths(tree)
    assert any(p.endswith(".tar/kernel.img") for p in paths), paths
    assert any(p.endswith(".tar/acme.conf") for p in paths)
    # (the shell-installer handler takes a script it recognises; the generic carve is the fallback for others)
    top = tree.nodes[0]
    assert top.meta.get("script_payload") == len(script) or top.fmt == "shell-installer", top.meta


def test_script_with_appended_tar_of_compressed_members(tmp_path):
    # (ASUSTOR ADM) the tar's first member is an xz stream: the payload is the tar, not the xz inside its first member
    import lzma
    script = b"#!/bin/sh\necho installing\nexit 0;\n"
    payload = _tar({"initramfs": lzma.compress(_noise(70_000), format=lzma.FORMAT_XZ),
                    "acme.conf": b"name=acme\n"})
    paths = _paths(_scan(tmp_path, "fw.img", script + payload))
    assert any(p.endswith("/initramfs") and ".tar/" in p for p in paths), paths
    assert any(p.endswith(".tar/acme.conf") for p in paths), paths


def test_script_payload_start_needs_a_binary_payload():
    assert unmask.script_payload_start(io.BytesIO(b"#!/bin/sh\n" + b"echo a\n" * 20000), 140010) is None
    data = b"#!/bin/sh\nexit 0\n" + b"\0" * 70000
    assert unmask.script_payload_start(io.BytesIO(data), len(data)) == 17


def _elf32(body_len: int = 20000) -> bytes:
    shoff = 52 + body_len
    hdr = b"\x7fELF\x01\x01\x01" + b"\0" * 9 + struct.pack("<HHIIIIIHHHHHH", 2, 40, 1, 0x8000, 0, shoff, 0, 52, 0,
                                                            0, 40, 2, 1)
    return hdr + _noise(body_len, 2) + b"\0" * 80


def test_elf_inside_a_vendor_wrapper(tmp_path):
    elf = _elf32()
    blob = b"WRAP" + _noise(0x704, 3) + elf + _noise(70_000, 4)
    tree = _scan(tmp_path, "update.signed", blob)
    child = [n for n in tree.nodes if n.path.endswith("/@0x708.elf")]
    assert child and child[0].size == len(elf) and child[0].fmt == "elf"


def test_xor_obfuscated_body(tmp_path):
    key = bytes(range(0xA1, 0xB1))
    plain = (b"H" * 64 + b"\0" * 4096 + gzip.compress(_tar({"etc/acme-release": b"ACME 1.0\n" * 50,
                                                           "bin/tool": _noise(200_000, 5)}))
             + b"\0" * 4096)
    blob = unmask.xor_bytes(plain, key, 0)
    tree = _scan(tmp_path, "cam.bin", blob)
    assert tree.nodes[0].meta.get("xor_key") == key.hex()
    assert any(p.endswith("etc/acme-release") for p in _paths(tree)), _paths(tree)


def test_gzip_with_a_bad_trailer_keeps_its_data(tmp_path):
    # the file sits near the end of the stream, in the decode call whose trailer check fails
    inner = _tar({"bin/tool": _noise(300_000, 14), "etc/acme-release": b"ACME 2.0\n" * 50,
                  "var/pad": _noise(20_000, 16)})
    gz = bytearray(gzip.compress(inner))
    gz[-8] ^= 0xFF  # the CRC32 of the trailer no longer matches
    tree = _scan(tmp_path, "rootfs.img", _noise(70_000, 15) + bytes(gz))
    assert any(p.endswith("etc/acme-release") for p in _paths(tree)), _paths(tree)
    assert any(n.meta.get("damaged_stream") for n in tree.nodes) or any(
        "damaged stream" in w for n in tree.nodes for w in n.meta.get("warnings", []))


def test_damaged_file_system_salvages_unlisted_programs(tmp_path):
    # (UniFi Protect CV22) a rootfs decoded from a stream whose check fails: directories past a damaged point do
    # not list their files, so the ELF programs inside its bytes are carved as files of that file system
    elf = _elf32(30_000)
    inner = _tar({"bin/tool": _noise(300_000, 20), "etc/acme-release": b"ACME 3.0\n" * 50,
                  "var/blob": _noise(5000, 17) + elf + _noise(5000, 18)})
    gz = bytearray(gzip.compress(inner))
    gz[-8] ^= 0xFF
    tree = _scan(tmp_path, "rootfs.img", _noise(70_000, 19) + bytes(gz))
    tar = [n for n in tree.nodes if n.meta.get("salvaged_elves")]
    assert tar, [(n.path, n.meta.get("warnings")) for n in tree.nodes]
    got = [n for n in tree.nodes if n.meta.get("salvaged")]
    assert len(got) == 1 and got[0].size == len(elf) and got[0].root == tar[0].id, [n.path for n in got]


def test_intact_file_system_is_not_salvaged(tmp_path):
    # the same tree from a sound stream: the reader lists everything, nothing is carved from it
    elf = _elf32(30_000)
    inner = _tar({"bin/tool": _noise(300_000, 20), "etc/acme-release": b"ACME 3.0\n" * 50,
                  "var/blob": _noise(5000, 17) + elf + _noise(5000, 18)})
    tree = _scan(tmp_path, "rootfs.img", _noise(70_000, 19) + gzip.compress(inner))
    assert not any(n.meta.get("salvaged") for n in tree.nodes)


def test_xor_needs_a_readable_result(tmp_path):
    # repeated blocks in random data, but nothing readable once decoded: left as unknown data
    blob = b"".join(_noise(4000, i) + bytes(range(16)) * 8 for i in range(40))
    tree = _scan(tmp_path, "blob.bin", blob)
    assert "xor_key" not in tree.nodes[0].meta and tree.nodes[0].meta.get("unknown_blob")


def _lz4_chunks(data: bytes) -> bytes:
    lz4b = pytest.importorskip("lz4.block")
    out = [b"\xaa\x1d\x7f\x50"]
    for i in range(0, len(data), 1 << 16):
        c = lz4b.compress(data[i:i + (1 << 16)], store_size=False)
        out.append(struct.pack("<I", len(c)) + c)
    return b"".join(out)


def _pfs(files: dict[str, bytes]) -> bytes:
    table, body = [], b""
    for name, data in files.items():
        table.append(name.encode().ljust(32, b"\0") + struct.pack("<III", 0, len(body), len(data)))
        body += data
    return b"PFS/1.0" + b"\0" * 7 + struct.pack("<H", len(files)) + b"".join(table) + body


def test_draytek_lz4_chunks_and_pfs(tmp_path):
    css = b"/*! normalize.css v3.0.2 | MIT License | git.io/normalize */\nhtml{font-family:sans-serif}\n"
    fs = _pfs({"V2000\\swm.css": _lz4_chunks(css), "V2000\\SYSINFO.TXT": b"Vigor\n"})
    rtos = (b"Acme RTOS 1.0\0" * 10000)[:150_000]
    blob = b"\x00" * 0x100 + _noise(0x200, 6) + _lz4_chunks(rtos) + b"\0" * 16 + _lz4_chunks(fs)
    tree = _scan(tmp_path, "v1000.all", blob)
    paths = _paths(tree)
    rt = [n for n in tree.nodes if n.path.endswith(".draytek-lz4/decompressed") and n.size == len(rtos)]
    assert rt, paths
    assert any(p.endswith("V2000/swm.css/swm.css") for p in paths), paths
    assert any(p.endswith("V2000/SYSINFO.TXT") for p in paths)


def _ebl(base: int, prog: list[tuple[int, bytes]], tag: int = 0xFD03) -> bytes:
    aat = _noise(128, 7)
    hdr_data = struct.pack(">HHII", 0x0201, 0xE350, base, 0) + aat + b"\0" * 8
    out = struct.pack(">HH", 0, len(hdr_data)) + hdr_data
    for addr, data in prog:
        out += struct.pack(">HHI", tag, 4 + len(data), addr) + data
    return out + struct.pack(">HHI", 0xFC04, 4, 0) + b"\xff" * 4


def _ota(image: bytes, extra: bytes = b"") -> bytes:
    elements = struct.pack("<HI", 0, len(image)) + image + extra
    total = 56 + len(elements)
    hdr = (struct.pack("<IHHHHHIH", 0x0BEEF11E, 0x0100, 56, 0, 0x117C, 0x2803, 0x23093631, 2)
           + b"EBL acme_bulb".ljust(32, b"\0") + struct.pack("<I", total))
    return hdr + elements


def test_zigbee_ota_with_ebl(tmp_path):
    code = b"AcmeZigbee stack 6.7.8\0" + _noise(5000, 8)
    ebl = _ebl(0x4000, [(0x4080, code[:3000]), (0x4080 + 3000, code[3000:])])
    blob = b"NGIS" + _noise(0x1e4, 9) + _ota(ebl, struct.pack("<HI", 0xFFBF, 64) + _noise(64, 10)) + _noise(512, 11)
    tree = _scan(tmp_path, "bulb.ota.signed", blob)
    flash = [n for n in tree.nodes if n.path.endswith(".zigbee-ota/image.bin/flash.bin")]
    assert flash, _paths(tree)
    data = tree.blob_path(flash[0]).read_bytes()
    assert data[0x80:0x80 + len(code)] == code and len(data) == 0x80 + len(code)
    assert any(p.endswith("/element-ffbf.bin") for p in _paths(tree))


def test_encrypted_ebl_is_left_as_it_is(tmp_path):
    ebl = _ebl(0x4000, [(0x4080, _noise(3000, 12))], tag=0xF907)
    tree = _scan(tmp_path, "enc.ebl", ebl + _noise(70_000, 13))
    assert not any(p.endswith("flash.bin") for p in _paths(tree))
