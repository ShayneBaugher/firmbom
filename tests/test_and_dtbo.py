"""Android DT table images (and_dtbo.py): dtbo.img and dtb.img."""

from __future__ import annotations

import os
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor

FX = Path(__file__).parent / "fixtures" / "and"


def _scan(tmp_path: Path, data: bytes, name: str = "dtbo.img"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def test_dtbo_entries_are_extracted_with_their_ids(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_dtbo.img").read_bytes())
    root = tree.nodes[0]
    assert root.fmt == "dt-table"
    info = root.meta["format_info"]["dt_table"]
    # values of `mkdtboimg.py dump` for this image
    assert info["version"] == 0 and info["page_size"] == 2048
    e0, e1 = info["entries"]
    assert (e0["id"], e0["rev"], e0["size"], e0["custom"][0]) == ("0x11", "0x3", 252, "0xabc")
    assert (e1["id"], e1["rev"], e1["size"]) == ("0x10", "0x2", 244)
    assert e0["model"] == "Acme Phone rev A" and e0["compatible"] == "acme,phone acme,soc1"
    assert e1["model"] == "Acme Phone rev B" and e1["compatible"] == "acme,phone-b"
    files = {n.path.rsplit("/", 1)[-1]: n for n in tree.nodes if n.path.endswith(".dtb")}
    assert sorted(files) == ["dtbo_00.dtb", "dtbo_01.dtb"]
    assert tree.blob_path(files["dtbo_00.dtb"]).read_bytes()[:4] == b"\xd0\x0d\xfe\xed"
    assert files["dtbo_00.dtb"].size == 252


def test_padded_partition_image_and_truncation(tmp_path):
    data = (FX / "acme_dtbo.img").read_bytes()
    tree = _scan(tmp_path, data + b"\xff" * 4096)  # a partition image is padded: the table still ends at total_size
    assert tree.nodes[0].fmt == "dt-table"
    assert _scan(tmp_path / "t", data[:400]).nodes[0].fmt != "dt-table"  # a table cut short is not trusted


def test_hostile_headers_are_not_tables(tmp_path):
    good = (FX / "acme_dtbo.img").read_bytes()
    for off, val in ((4, 1 << 31),     # total_size past the file
                     (16, 1 << 30),    # an absurd entry count
                     (12, 3),          # entry size too small
                     (20, 1 << 28)):   # entries offset outside the table
        bad = bytearray(good)
        struct.pack_into(">I", bad, off, val)
        assert _scan(tmp_path / f"h{off}", bytes(bad)).nodes[0].fmt != "dt-table"
    bad = bytearray(good)
    struct.pack_into(">I", bad, 32, 0x7FFFFFF0)  # first entry's size beyond the table
    assert _scan(tmp_path / "e", bytes(bad)).nodes[0].fmt != "dt-table"


def test_entry_pointing_outside_is_reported_not_fatal(tmp_path):
    bad = bytearray((FX / "acme_dtbo.img").read_bytes())
    struct.pack_into(">I", bad, 32 + 32 + 4, 0x10000)  # second entry: offset beyond the table
    tree = _scan(tmp_path, bytes(bad))
    root = tree.nodes[0]
    assert root.fmt == "dt-table"
    assert any("outside the table" in w for w in root.meta["warnings"])
    assert any(n.path.endswith("dtbo_00.dtb") for n in tree.nodes) and not any(n.path.endswith("dtbo_01.dtb") for n in tree.nodes)


def test_random_data_is_not_a_table(tmp_path):
    blob = struct.pack(">I", 0xD7B7AB1E) + os.urandom(4000)
    assert _scan(tmp_path, blob).nodes[0].fmt != "dt-table"
