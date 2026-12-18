"""ODX-D service listing with request and positive-response prefixes (auto2_odx). Expected values: odxtools' reading of the
same PDX files (fixtures/auto13/odx/odxtools_readback.json)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto13" / "odx"
REF = json.loads((FIX / "odxtools_readback.json").read_text())


def scan(tmp_path: Path, src: Path):
    return Extractor(tmp_path, isolate=False).scan(src)


@pytest.mark.parametrize("name", sorted(REF))
def test_services_equal_odxtools(tmp_path, name):
    t = scan(tmp_path, FIX / name)
    node = next(n for n in t.nodes if n.path.endswith(".odx-d/services.txt"))
    rows = [ln.split("\t") for ln in t.blob_path(node).read_text(encoding="utf-8").splitlines()]
    want = {(r["layer"], r["service"]): r for r in REF[name]}
    assert len(rows) >= 9
    for layer, service, semantic, request, positive in rows:
        w = want[(layer, service)]
        assert (semantic, request) == (w["semantic"], w["request"]), (layer, service)
        assert set(filter(None, positive.split("|"))) <= set(w["positive"]) | {""}, (layer, service)
    assert any(r[3] == "1000" and r[4] == "50" for r in rows)  # a diagnostic session control request and its response


def _scan_text(tmp_path: Path, text: str):
    src = tmp_path / "x.odx-d"
    src.write_text(text, encoding="utf-8")
    return scan(tmp_path / "w", src)


ODX = """<?xml version="1.0" encoding="UTF-8"?>
<ODX MODEL-VERSION="2.2.0"><DIAG-LAYER-CONTAINER ID="c"><SHORT-NAME>acme</SHORT-NAME><BASE-VARIANTS>
<BASE-VARIANT ID="b"><SHORT-NAME>base</SHORT-NAME><DIAG-COMMS>
<DIAG-SERVICE ID="s1" SEMANTIC="DATA"><SHORT-NAME>read_id</SHORT-NAME><REQUEST-REF ID-REF="r1"/>
<POS-RESPONSE-REFS><POS-RESPONSE-REF ID-REF="p1"/></POS-RESPONSE-REFS></DIAG-SERVICE></DIAG-COMMS>
<REQUESTS><REQUEST ID="r1"><SHORT-NAME>rq</SHORT-NAME><PARAMS>
<PARAM xsi:type="CODED-CONST"><SHORT-NAME>sid</SHORT-NAME><BYTE-POSITION>0</BYTE-POSITION><CODED-VALUE>34</CODED-VALUE>
<DIAG-CODED-TYPE><BIT-LENGTH>8</BIT-LENGTH></DIAG-CODED-TYPE></PARAM>
<PARAM xsi:type="CODED-CONST"><SHORT-NAME>did</SHORT-NAME><BYTE-POSITION>1</BYTE-POSITION><CODED-VALUE>61840</CODED-VALUE>
<DIAG-CODED-TYPE><BIT-LENGTH>16</BIT-LENGTH></DIAG-CODED-TYPE></PARAM>
<PARAM xsi:type="VALUE"><SHORT-NAME>x</SHORT-NAME><BYTE-POSITION>3</BYTE-POSITION></PARAM>
<PARAM xsi:type="CODED-CONST"><SHORT-NAME>late</SHORT-NAME><BYTE-POSITION>4</BYTE-POSITION><CODED-VALUE>7</CODED-VALUE>
<DIAG-CODED-TYPE><BIT-LENGTH>8</BIT-LENGTH></DIAG-CODED-TYPE></PARAM></PARAMS></REQUEST></REQUESTS>
<POS-RESPONSES><POS-RESPONSE ID="p1"><SHORT-NAME>pr</SHORT-NAME><PARAMS>
<PARAM xsi:type="CODED-CONST"><SHORT-NAME>sid</SHORT-NAME><BYTE-POSITION>0</BYTE-POSITION><CODED-VALUE>0x62</CODED-VALUE>
<DIAG-CODED-TYPE><BIT-LENGTH>8</BIT-LENGTH></DIAG-CODED-TYPE></PARAM></PARAMS></POS-RESPONSE></POS-RESPONSES>
</BASE-VARIANT></BASE-VARIANTS></DIAG-LAYER-CONTAINER></ODX>"""


def test_prefix_stops_at_the_first_non_constant_parameter(tmp_path):
    t = _scan_text(tmp_path, ODX)
    node = next(n for n in t.nodes if n.path.endswith("services.txt"))
    assert t.blob_path(node).read_text(encoding="utf-8").strip() == "base\tread_id\tDATA\t22f190\t62"


def test_hostile_values_do_not_break_the_listing(tmp_path):
    bad = ODX.replace("<CODED-VALUE>61840", "<CODED-VALUE>99999999999999999999").replace("<BIT-LENGTH>16", "<BIT-LENGTH>12")
    t = _scan_text(tmp_path, bad)
    node = next(n for n in t.nodes if n.path.endswith("services.txt"))
    assert re.fullmatch(r"base\tread_id\tDATA\t22\t62", t.blob_path(node).read_text(encoding="utf-8").strip())
