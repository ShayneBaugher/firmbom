"""Qualcomm Firehose rawprogram / patch XML (handlers/soc_qcom_flash.py): constructed files in the layout the QDL and edl
tools read; no vendor package was available."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.soc_qcom_flash import QcomFlashXml, parse_flash_xml

FIX = Path(__file__).parent / "fixtures" / "soc" / "qcom"


def scan(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / name
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out, info = {}, {}
    for n in tree.nodes:
        info.update(n.meta.get("format_info", {}))
        if n.parent is not None and n.path.startswith(prefix):
            out[n.path[len(prefix):]] = (tree.blob_path(n).read_bytes() if n.kind == "file" else None, n.meta)
    return tree, info, out


def test_rawprogram_lists_partitions_files_and_sparse_chunks(tmp_path):
    _t, info, out = scan(tmp_path, (FIX / "rawprogram0_demo.xml").read_bytes(), "rawprogram0.xml")
    assert info["qcom_flash_programs"] == 7 and info["qcom_flash_patches"] == 0
    assert info["qcom_flash_sector_sizes"] == ["512"] and info["qcom_flash_physical_partitions"] == ["0"]
    assert info["qcom_flash_files"] == ["gpt_backup0.bin", "gpt_main0.bin", "sbl1.mbn", "system_0.img", "system_1.img",
                                        "tz.mbn"]
    assert info["qcom_flash_sparse_files"] == 2
    rows = out["programs.tsv"][0].decode().splitlines()
    assert rows[0].split("\t")[:2] == ["label", "filename"]
    assert rows[2].split("\t")[:5] == ["sbl1", "sbl1.mbn", "0", "34", "1024"]
    assert any("NUM_DISK_SECTORS-33." in r for r in rows)  # expressions are kept as written


def test_patch_file_lists_fixups(tmp_path):
    _t, info, out = scan(tmp_path, (FIX / "patch0_demo.xml").read_bytes(), "patch0.xml")
    assert info["qcom_flash_patches"] == 3 and info["qcom_flash_physical_partitions"] == ["0", "1"]
    rows = out["patches.tsv"][0].decode().splitlines()
    assert rows[1].split("\t")[:6] == ["DISK", "0", "1", "32", "8", "NUM_DISK_SECTORS-1."]


def test_other_xml_and_binary_are_not_flash_xml(tmp_path):
    img = tmp_path / "x.xml"
    cases = (b'<?xml version="1.0"?><data><program name="x"/></data>', b"<?xml?><manifest></manifest>", b"<?xml\0\0\0",
             b'<data><patch value="1"/></data>', b"")
    for data in cases:
        img.write_bytes(data)
        with open(img, "rb") as f:
            assert QcomFlashXml().probe(f, 0, len(data)) is None


def test_entities_are_not_expanded_and_huge_lists_are_capped(tmp_path):
    bomb = (b'<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "' + b"A" * 1000 + b'">]><data>' +
            b'<program start_sector="&a;&a;&a;" filename="a.bin"/>' * 5000 + b"</data>")
    _t, info, out = scan(tmp_path, bomb, "rawprogram1.xml")
    assert info["qcom_flash_programs"] == 4096
    assert "&a;" in out["programs.tsv"][0].decode()


def test_parse_ignores_attribute_order_and_missing_fields():
    got = parse_flash_xml('<data><program filename="a" start_sector="5"/><patch byte_offset="1" what="w"/></data>')
    assert got["program"][0] == {"filename": "a", "start_sector": "5"} and got["patch"][0]["what"] == "w"
