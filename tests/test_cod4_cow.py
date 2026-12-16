"""Android COW images, named with their operation counts. Built from the cow_format.h layout (no tool here writes or reads
COW files): not verified on a real sample."""

from __future__ import annotations

import io
import struct

from test_cod_support import scan_bytes

from firmbom.extract.handlers import cod4_cow as C

MAGIC = struct.pack("<Q", 0x436F77634F572121)


def v3(ops: list[int], comp: int = 4, block: int = 4096, buf: int = 0x200000) -> bytes:
    hdr = MAGIC + struct.pack("<HHHHHIIQI", 3, 0, 78, 0, 16, block, 0, 0, buf)
    hdr += struct.pack("<QIIQQII", 0, 0, 0, len(ops), len(ops) + 2, comp, 65536)
    table = b"".join(struct.pack("<IIQ", 0, i, (t << 60) | i) for i, t in enumerate(ops))
    return hdr + bytes(buf) + table + bytes(32) + b"\0" * 64


def v2(num_ops: int = 5) -> bytes:
    hdr = MAGIC + struct.pack("<HHHHHIIQI", 2, 0, 38, 84, 20, 4096, 0, 0, 0x200000)
    footer = struct.pack("<BBHQQ", 255, 0, 64, 100, num_ops) + bytes(64)
    return hdr + bytes(0x200000) + b"\0" * 100 + footer


def test_v3_operation_table_is_counted(tmp_path):
    data = v3([2, 2, 1, 3, 6, 4])
    m = C.Cod4Cow().probe(io.BytesIO(data), 0, len(data))
    assert m.info["version"] == 3 and m.info["compression"] == "zstd" and m.info["op_count"] == 6
    tree = scan_bytes(tmp_path, "system.cow", data)
    n = tree.nodes[0]
    assert n.fmt == "android-cow"
    assert n.meta["format_info"]["cow_ops"] == {"replace": 2, "copy": 1, "zero": 1, "xor": 1, "label": 1}
    assert any("cannot be rebuilt" in w for w in n.meta["warnings"])


def test_v2_footer_count(tmp_path):
    tree = scan_bytes(tmp_path, "old.cow", v2(7))
    assert tree.nodes[0].meta["format_info"]["cow_ops"] == {"ops (footer)": 7}


def test_damaged_headers_do_not_match():
    good = v3([2, 1])
    h = C.Cod4Cow()
    for pos, fmt, val in ((8, "<H", 9), (12, "<H", 5), (16, "<H", 7), (18, "<I", 17), (18, "<I", 1 << 30)):
        bad = bytearray(good)
        struct.pack_into(fmt, bad, pos, val)
        assert h.probe(io.BytesIO(bytes(bad)), 0, len(bad)) is None
    assert h.probe(io.BytesIO(good[:90]), 0, 90) is None  # operation table beyond the file
    assert h.probe(io.BytesIO(MAGIC + bytes(200)), 0, 208) is None
