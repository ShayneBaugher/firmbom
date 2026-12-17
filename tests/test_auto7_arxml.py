"""Round 7 automotive lane: definitions-only ARXML is opened and listed (auto2_calib)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto7"


def run(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def _independent_counts(data: bytes) -> Counter:
    """Elements directly in an ELEMENTS list of an AR-PACKAGE, read with ElementTree (namespace stripped)."""
    root = ET.fromstring(data)
    out: Counter = Counter()

    def local(e):
        return e.tag.rsplit("}", 1)[-1]

    def walk(pkg):
        for child in pkg:
            if local(child) == "ELEMENTS":
                out.update(local(e) for e in child)
            elif local(child) == "AR-PACKAGES":
                for sub in child:
                    walk(sub)
    for top in root.iter():
        if local(top) == "AR-PACKAGES" and local(root) == "AUTOSAR":
            for pkg in top:
                walk(pkg)
            break
    return out


@pytest.mark.parametrize("name", ["DataTypes.arxml", "PortInterfaces.arxml"])
def test_definitions_only_arxml_is_opened_and_matches_an_independent_count(tmp_path, name):
    data = (FIX / name).read_bytes()
    t = run(tmp_path, data, name)
    assert t.nodes[0].fmt == "arxml" and t.nodes[0].extracted
    assert not t.stats.unextracted_containers and not t.stats.errors
    info = t.nodes[0].meta["format_info"]
    assert info["arxml_definitions_only"] is True
    assert info["arxml_items"] == dict(_independent_counts(data))
    comp = next(n for n in t.nodes if n.path.endswith("components.txt"))
    lines = t.blob_path(comp).read_text().splitlines()
    assert len(lines) == sum(info["arxml_items"].values())
    assert all(ln.split("\t")[1].startswith("/") for ln in lines)


def test_complete_arxml_skeleton_is_opened_empty_and_a_cut_one_is_not_this_format(tmp_path):
    body = b'<?xml version="1.0"?>\n<AUTOSAR xmlns="http://autosar.org/schema/r4.0"><AR-PACKAGES></AR-PACKAGES></AUTOSAR>\n'
    t = run(tmp_path / "a", body, "empty.arxml")
    assert t.nodes[0].fmt == "arxml" and t.nodes[0].meta["format_info"]["opened_empty"] is True
    assert not t.stats.unextracted_containers and not t.stats.errors
    t = run(tmp_path / "b", body[:-20], "cut.arxml")
    assert not t.nodes[0].extracted


def test_kcd_with_no_message_is_opened_empty(tmp_path):
    body = (b'<?xml version="1.0"?>\n<NetworkDefinition xmlns="http://kayak.2codeornot2code.org/1.0">' +
            b'<Document name="x" version="1"/><Bus name="Motor" baudrate="500000"/></NetworkDefinition>\n')
    t = run(tmp_path, body, "empty.kcd")
    info = t.nodes[0].meta["format_info"]
    assert t.nodes[0].fmt == "kcd" and info["opened_empty"] is True and info["kcd_buses"] == ["Motor 500000"]
    assert not t.stats.unextracted_containers


def test_unbalanced_and_truncated_arxml_does_not_raise(tmp_path):
    data = (FIX / "DataTypes.arxml").read_bytes()
    for cut in (len(data) // 3, len(data) // 2, len(data) - 40):
        t = run(tmp_path / str(cut), data[:cut], "cut.arxml")
        assert t.nodes


def test_small_raw_mcu_image_does_not_spend_the_transform_pass_budget(tmp_path):
    """A raw Cortex-M image shorter than the transform sample: its byte-swapped and bit-reversed copies are tiny,
    every attempt is validated, none matches, and no limit is reported."""
    t = run(tmp_path, (FIX / "cortexm-gcc.bin").read_bytes(), "cortexm-gcc.bin")
    assert not t.stats.limits_hit
    assert not [n for n in t.nodes if "transform" in n.meta]
