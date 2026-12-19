"""ODX-D DTC tables (auto2_odx, DTC-DOP columns added in round 14). Expected values: odxtools 11.8 reading of the same PDX
(fixtures/auto14/odx/odxtools_dtc.json); odxtools also lists DTC-DOPs a variant inherits, this handler lists the declared ones."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto14" / "odx"
REF = json.loads((FIX / "odxtools_dtc.json").read_text())


def dtcs(tmp_path: Path, data: bytes, name: str):
    p = tmp_path / name
    p.write_bytes(data)
    t = Extractor(tmp_path / "w", isolate=False).scan(p)
    node = next(n for n in t.nodes if n.path.endswith("dtcs.txt"))
    return [ln.split("\t") for ln in t.blob_path(node).read_text(encoding="utf-8").splitlines()]


def test_dtc_table_equals_odxtools(tmp_path):
    rows = dtcs(tmp_path, (FIX / "somersault_dtc.pdx").read_bytes(), "somersault_dtc.pdx")
    want = [r for r in REF if r["layer"] == "somersault_base_variant"]
    assert len(rows) == len(want) == 5
    for row, w in zip(rows, want):
        layer, short, code, display, dop, bits, level, temp, text = row
        assert (layer, short, int(code), display, dop, int(bits), text) == (
            w["layer"], w["short"], w["code"], w["display"], w["dop"], w["bits"], w["text"])
        assert level == ("" if w["level"] is None else str(w["level"]))
        assert (temp == "temporary") == w["temp"]


def test_hostile_dtc_markup_is_bounded(tmp_path):
    body = "<DTC-DOP ID=\"a\"><SHORT-NAME>d</SHORT-NAME><DTCS>" + "<DTC ID=\"x\"><SHORT-NAME>n</SHORT-NAME></DTC>" * 6000
    doc = ('<?xml version="1.0"?><ODX MODEL-VERSION="2.2.0"><DIAG-LAYER-CONTAINER ID="a"><SHORT-NAME>c</SHORT-NAME>'
           '<BASE-VARIANTS><BASE-VARIANT ID="b"><SHORT-NAME>bv</SHORT-NAME><DIAG-DATA-DICTIONARY-SPEC><DTC-DOPS>' + body +
           "</DTCS></DTC-DOP></DTC-DOPS></DIAG-DATA-DICTIONARY-SPEC></BASE-VARIANT></BASE-VARIANTS></DIAG-LAYER-CONTAINER></ODX>")
    assert len(dtcs(tmp_path, doc.encode(), "x.odx-d")) == 5000