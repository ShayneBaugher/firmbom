"""VM disk images (QCOW v1/v2/v3, VMDK sparse + streamOptimized, VHD dynamic, VDI) expand to the raw disk.

The gzip'd fixtures were made from one invented 1 MiB raw disk with VirtualBox's convertfromraw; the
QCOW2 v3 images are built here, since VirtualBox only writes QCOW version 1."""

import gzip
import hashlib
import struct
import zlib
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "vmdisk"
RAW_SHA256 = "3e7fd6bf6ab8e7be2803b94f884abea1049e5250f599793180ae5a678e697979"


def _disks(tree):
    return [n for n in tree.nodes if n.kind == "file" and n.path.endswith("/disk.raw") and n.sha256]


@pytest.mark.parametrize("name", ["v1.qcow", "sparse.vmdk", "stream.vmdk", "dyn.vhd"])
def test_virtualbox_images_expand_byte_exact(tmp_path, name):
    img = tmp_path / name
    img.write_bytes(gzip.decompress((FIX / f"{name}.gz").read_bytes()))
    tree = Extractor(tmp_path / "w").scan(img)
    disks = _disks(tree)
    assert len(disks) == 1
    data = tree.blob_path(disks[0]).read_bytes()
    assert len(data) == 1 << 20 and hashlib.sha256(data).hexdigest() == RAW_SHA256


def _qcow2_v3(clusters: dict, size: int, cbits: int = 16, incompat: int = 0) -> bytes:
    """clusters: guest cluster index -> bytes (stored), ("z", bytes) compressed, or "zero" (flag)."""
    cs = 1 << cbits
    l1_off, l2_off, data_off = cs, 2 * cs, 3 * cs
    hdr = bytearray(cs)
    struct.pack_into(">4sIQIIQIIQQII", hdr, 0, b"QFI\xfb", 3, 0, 0, cbits, size, 0, 1, l1_off, 0, 0, 0)
    struct.pack_into(">QQQII", hdr, 72, incompat, 0, 0, 4, 104)
    l1 = struct.pack(">Q", l2_off | (1 << 63)).ljust(cs, b"\0")
    l2 = bytearray(cs)
    body = bytearray()
    x = 62 - (cbits - 8)
    for idx, c in sorted(clusters.items()):
        host = data_off + len(body)
        if c == "zero":
            e = 1
        elif isinstance(c, tuple):
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            comp = co.compress(c[1]) + co.flush()
            nsec = (len(comp) + (host & 511) + 511) // 512
            e = (1 << 62) | ((nsec - 1) << x) | host
            body += comp
            body += bytes(-len(body) % 512)
        else:
            e = host | (1 << 63)
            body += c.ljust(cs, b"\0")
        struct.pack_into(">Q", l2, idx * 8, e)
    return bytes(hdr) + l1 + bytes(l2) + bytes(body)


def test_qcow2_v3_stored_compressed_zero_and_unallocated(tmp_path):
    cs = 1 << 16
    a = b"ACME STORED CLUSTER " * 100
    b = b"ACME COMPRESSED CLUSTER " * 3000
    img = tmp_path / "d.qcow2"
    img.write_bytes(_qcow2_v3({0: a, 2: ("z", b[:cs]), 3: "zero"}, size=5 * cs))
    tree = Extractor(tmp_path / "w").scan(img)
    disks = _disks(tree)
    assert len(disks) == 1
    data = tree.blob_path(disks[0]).read_bytes()
    expect = a.ljust(cs, b"\0") + bytes(cs) + b[:cs] + bytes(2 * cs)
    assert data == expect


def test_qcow2_unsupported_feature_is_not_expanded(tmp_path):
    img = tmp_path / "x.qcow2"
    img.write_bytes(_qcow2_v3({0: b"ACME"}, size=1 << 16, incompat=0x4))  # external data file (extended L2 entries are read by fs3_qcow2x)
    tree = Extractor(tmp_path / "w").scan(img)
    assert not _disks(tree)


def test_truncated_headers_are_not_claimed(tmp_path):
    for name, blob in (("a.qcow2", b"QFI\xfb\0\0\0\x03" + bytes(20)), ("b.vmdk", b"KDMV" + bytes(30)),
                       ("c.vhd", b"conectix" + bytes(40))):
        p = tmp_path / name
        p.write_bytes(blob)
        assert not _disks(Extractor(tmp_path / ("w" + name)).scan(p))


def test_virtualbox_vdi_with_unallocated_blocks(tmp_path):
    img = tmp_path / "d4.vdi"
    img.write_bytes(gzip.decompress((FIX / "d4.vdi.gz").read_bytes()))
    tree = Extractor(tmp_path / "w").scan(img)
    disks = _disks(tree)
    assert len(disks) == 1
    data = tree.blob_path(disks[0]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == "6a906c78d59ab09db11e9359e6e4c8ce80666f1cc255cf488fa00cf6665aaca9"