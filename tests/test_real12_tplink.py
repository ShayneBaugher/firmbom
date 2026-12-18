"""Round 12, lane u12/real: the TP-Link v1/v2 firmware header (``tplink-fw``)."""

from __future__ import annotations

import hashlib
import os
import struct

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import real12_tplink as tp
from firmbom.extract.registry import by_name

KERNEL = b"".join(bytes([i % 251, (i * 7) % 256, (i >> 8) & 255, 3]) for i in range(900))
ROOTFS = b"hsqs" + bytes(range(256)) * 9
BOOT = b"BOOT" + bytes(range(1, 200))


def _image(boot: bytes = b"", ver: int = 0x01000000, md5: str = "ok", total_pad: int = 4096, fw_len=None) -> bytes:
    k_ofs = 512
    r_ofs = k_ofs + len(KERNEL)
    b_ofs = r_ofs + len(ROOTFS) if boot else 0
    body = KERNEL + ROOTFS + boot
    fw_length = fw_len if fw_len is not None else 512 + len(body) + total_pad
    h = bytearray(512)
    struct.pack_into(">I24s36sIII16sI16sIIIIIIIIII", h, 0, ver, b"Acme", b"r1-test", 0x12340001, 1, 0, bytes(16), 0,
                     bytes(16), 0, 0, 0xC0000000, fw_length, k_ofs, len(KERNEL), r_ofs, len(ROOTFS), b_ofs, len(boot))
    data = bytes(h) + body + b"\xff" * total_pad
    if md5 != "unset":
        salt = tp.SALT_BOOT if boot else tp.SALT_NORMAL
        h[76:92] = salt
        digest = hashlib.md5(bytes(h) + data[512:]).digest()
        h[76:92] = digest if md5 == "ok" else bytes(16 * [7])
        data = bytes(h) + data[512:]
    return data


def _scan(tmp_path, data: bytes, name: str = "fw.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    return Extractor(tmp_path / ("w-" + name), isolate=False).scan(p)


def _store(t, n):
    return n.size


def test_registered():
    assert by_name("tplink-fw") is not None


@pytest.mark.parametrize("boot", [b"", BOOT])
def test_opens_ranges_and_verifies_md5(tmp_path, boot):
    t = _scan(tmp_path, _image(boot))
    root = t.nodes[0]
    assert root.fmt == "tplink-fw" and root.extracted
    info = root.meta["format_info"]
    assert info["header_md5"] == "verified" and info["vendor"] == "Acme" and info["hw_id"] == 0x12340001
    sizes = {n.path.rsplit("/", 1)[-1]: n.size for n in t.nodes if n.kind == "file" and n.id != 0 and "." in n.path
             and n.path.rsplit("/", 1)[-1] in ("kernel.bin", "rootfs.bin", "boot.bin")}
    assert sizes["kernel.bin"] == len(KERNEL) and sizes["rootfs.bin"] == len(ROOTFS)
    assert ("boot.bin" in sizes) == bool(boot)


def test_v2_header_and_unset_md5(tmp_path):
    t = _scan(tmp_path, _image(ver=0x02000000, md5="unset"))
    root = t.nodes[0]
    assert root.fmt == "tplink-fw" and root.meta["format_info"]["header_md5"] == "unset"
    assert root.meta["format_info"]["version"] == 2


def test_md5_mismatch_is_warned_not_trusted(tmp_path):
    t = _scan(tmp_path, _image(md5="bad"))
    root = t.nodes[0]
    assert root.fmt == "tplink-fw" and root.meta["format_info"]["header_md5"] == "mismatch"
    assert any("MD5" in w for w in root.meta.get("warnings", []))


@pytest.mark.parametrize("mut", ["ver", "ofs", "len", "overlap", "short", "random"])
def test_hostile_headers_do_not_match(tmp_path, mut):
    d = bytearray(_image())
    if mut == "ver":
        d[0:4] = b"\x03\x00\x00\x00"
    elif mut == "ofs":
        struct.pack_into(">I", d, 128, 600)
    elif mut == "len":
        struct.pack_into(">I", d, 132, 0xFFFFFFF0)
    elif mut == "overlap":
        struct.pack_into(">I", d, 136, 600)
    elif mut == "short":
        d = d[:300]
    elif mut == "random":
        d = bytearray(os.urandom(8192))
    t = _scan(tmp_path, bytes(d))
    assert t.nodes[0].fmt != "tplink-fw"


def test_fw_length_beyond_file_is_refused(tmp_path):
    t = _scan(tmp_path, _image(fw_len=1 << 30))
    assert t.nodes[0].fmt != "tplink-fw"
