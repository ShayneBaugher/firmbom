"""Joining flash segments into address-mapped images (shared helper, text flash formats, ODX-F)."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.flashimage import MAX_IMAGE, Segment, plan_images


def seg(addr: int, n: int) -> Segment:
    return Segment(addr, n, data=bytes(n))


def test_adjacent_and_near_segments_form_one_group():
    g = plan_images([seg(0x100, 16), seg(0x110, 16), seg(0x130, 16)])
    assert [(x.start, x.end, x.members) for x in g] == [(0x100, 0x140, [0, 1, 2])]


def test_far_segments_split_and_order_is_by_address_not_input():
    g = plan_images([seg(0x200000, 8), seg(0x100, 8)])
    assert [(x.start, x.end) for x in g] == [(0x100, 0x108), (0x200000, 0x200008)]


def test_filler_may_not_outgrow_data():
    # one byte every 40 KiB: each gap is inside the 64 KiB join distance, but the filler would dwarf the data
    g = plan_images([seg(i * 40960, 1) for i in range(50)])
    assert len(g) > 1 and all(x.size <= 4096 + 4 * x.data_bytes + x.data_bytes for x in g)


def test_group_size_is_capped():
    g = plan_images([seg(0, MAX_IMAGE), seg(MAX_IMAGE, 16)])
    assert len(g) == 2


def test_overlaps_are_listed_and_empty_segments_ignored():
    g = plan_images([seg(0, 32), seg(16, 32), seg(100, 0)])
    assert len(g) == 1 and g[0].overlaps == [(16, 32)] and g[0].end == 48


def test_planning_is_deterministic():
    segs = [seg(a, 4) for a in (900, 0, 4, 9000, 8, 1 << 30)]
    assert [(g.start, g.end, g.members) for g in plan_images(segs)] == [(g.start, g.end, g.members)
                                                                        for g in plan_images(list(segs))]


def _ihex(addr: int, data: bytes) -> bytes:
    raw = bytes([len(data), addr >> 8 & 0xFF, addr & 0xFF, 0]) + data
    return b":" + raw.hex().upper().encode() + f"{(-sum(raw)) & 0xFF:02X}".encode() + b"\n"


def run(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def test_intel_hex_overlap_is_reported_later_record_wins(tmp_path):
    data = _ihex(0x100, b"A" * 16) + _ihex(0x108, b"B" * 16) + b":00000001FF\n"
    t = run(tmp_path, data, "acme.hex")
    (n,) = [n for n in t.kids(0)]
    assert n.path.endswith("seg_00000100.bin") and t.blob_path(n).read_bytes() == b"A" * 8 + b"B" * 16
    assert any("overlapping flash range" in w for w in t.nodes[0].meta["warnings"])


ODX = """<?xml version="1.0"?>
<ODX MODEL-VERSION="2.2.0"><FLASH ID="F"><SHORT-NAME>FL_Acme</SHORT-NAME><ECU-MEMS><ECU-MEM ID="E">
<SHORT-NAME>EM</SHORT-NAME><MEM><DATABLOCKS>
{blocks}
</DATABLOCKS><FLASHDATAS>
{datas}
</FLASHDATAS></MEM></ECU-MEM></ECU-MEMS></FLASH></ODX>
"""


def odx(parts: list[tuple[str, int, bytes, str]]) -> bytes:
    blocks = "".join(
        f'<DATABLOCK ID="DB_{n}" TYPE="CODE"><SHORT-NAME>DB_{n}</SHORT-NAME><FLASHDATA-REF ID-REF="FD_{n}"/><SEGMENTS>'
        f"<SEGMENT ID=\"S{n}\"><SHORT-NAME>S{n}</SHORT-NAME><SOURCE-START-ADDRESS>{a:08X}</SOURCE-START-ADDRESS>"
        f"</SEGMENT></SEGMENTS></DATABLOCK>" for n, a, _d, _m in parts)
    datas = "".join(
        f'<FLASHDATA ID="FD_{n}" xsi:type="INTERN-FLASHDATA" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f'<SHORT-NAME>FD_{n}</SHORT-NAME><DATAFORMAT SELECTION="BINARY"/>'
        f'<ENCRYPT-COMPRESS-METHOD TYPE="A_BYTEFIELD">{m}</ENCRYPT-COMPRESS-METHOD><DATA>{d.hex()}</DATA></FLASHDATA>'
        for n, _a, d, m in parts)
    return ODX.format(blocks=blocks, datas=datas).encode()


def test_odx_binary_datablocks_are_joined_by_address(tmp_path):
    t = run(tmp_path, odx([("A", 0x8000, b"Acme boot ", "00"), ("B", 0x800A, b"loader 1.0", "00"),
                           ("C", 0x400000, b"calibration", "00")]), "acme.odx-f")
    names = {n.path.rsplit("/", 1)[-1]: n for n in t.kids(0)}
    joined = names["image_00008000-00008014.bin"]
    assert t.blob_path(joined).read_bytes() == b"Acme boot loader 1.0"
    assert t.blob_path(names["FD_C.bin"]).read_bytes() == b"calibration"
    assert joined.meta["load_address"] == "0x00008000"


def test_odx_encrypted_or_compressed_flashdata_is_named_not_emitted(tmp_path):
    t = run(tmp_path, odx([("A", 0x8000, b"stored bytes", "01"), ("B", 0x9000, b"stored bytes 2", "10"),
                           ("C", 0xA000, b"plain bytes", "00")]), "acme.odx-f")
    names = {n.path.rsplit("/", 1)[-1]: n for n in t.kids(0)}
    assert names["FD_A.bin.encrypted"].kind == "other" and names["FD_B.bin.compressed"].kind == "other"
    assert "FD_A.bin" not in names and "FD_B.bin" not in names and "FD_C.bin" in names
    assert any("encrypted (method 1)" in w for w in t.nodes[0].meta["warnings"])
