"""Android super images end to end: a sparse-wrapped super extracted through the real scan, A/B partition
names, a retrofit extent on a second block device, and a virtual extent that leaves the other partitions
intact. Images come from the test_partitions_boot builders (invented partition names)."""

from __future__ import annotations

import hashlib
import struct

from firmbom.extract.handlers import partitions as pt

from test_partitions_boot import content, make_sparse, make_super, run
from handler_ctx import _run

HDR, TABLES = 12288, 12416          # metadata slot 0 header and its tables in make_super()
EXT0 = TABLES + 104                 # extent table: 24-byte records (sectors, target type, target data, source)


def _reseal(img: bytearray) -> bytes:
    """Recompute the tables hash and the header hash after an edit (the header hash covers the header with its
    own hash field zeroed)."""
    size = struct.unpack_from("<I", img, HDR + 44)[0]
    img[HDR + 48:HDR + 80] = hashlib.sha256(bytes(img[TABLES:TABLES + size])).digest()
    img[HDR + 12:HDR + 44] = bytes(32)
    img[HDR + 12:HDR + 44] = hashlib.sha256(bytes(img[HDR:HDR + 128])).digest()
    return bytes(img)


def _edited(edit) -> bytes:
    img = bytearray(make_super())
    edit(img)
    return _reseal(img)


def test_sparse_wrapped_super_extracts_both_logical_partitions(tmp_path):
    tree = run(tmp_path, make_sparse([("raw", make_super())]), "super.simg")
    by_name = {n.path.rsplit("/", 1)[-1]: n for n in tree.nodes if n.kind == "file"}
    system = content(tree, by_name["system_a.img"])
    vendor = content(tree, by_name["vendor_a.img"])
    assert system == b"S" * 4096 + bytes(2048)   # eight sectors of data, then four of zero fill
    assert vendor == b"V" * 2048


def test_retrofit_extent_on_a_second_block_device_is_named_not_read(tmp_path):
    def retrofit(img: bytearray) -> None:
        img[EXT0 + 2 * 24 + 20:EXT0 + 2 * 24 + 24] = struct.pack("<I", 1)   # vendor_a's extent: device 1
    ctx = _run(tmp_path, pt.SuperImage(), _edited(retrofit))
    assert "vendor_a.img" not in ctx.files
    assert "system_a.img" in ctx.files
    assert ctx.warnings == ["LP partition 'vendor_a' is on block device '#1' (retrofit), not in this super"]


def test_virtual_extent_lists_a_snapshot_and_keeps_the_rest(tmp_path):
    def virtual(img: bytearray) -> None:
        img[EXT0 + 24 + 8:EXT0 + 24 + 12] = struct.pack("<I", 2)   # system_a's zero extent: virtual type
    ctx = _run(tmp_path, pt.SuperImage(), _edited(virtual))
    assert ctx.files == {"vendor_a.img": b"V" * 2048}          # the snapshot's bytes are not read
    assert ctx.warnings == ["LP partition 'system_a' (6144 bytes) is a virtual snapshot (copy-on-write during an "
                            "update): its contents are not in this image"]
    assert ctx.meta["snapshot_partitions"] == [{"name": "system_a", "bytes": 6144}]
