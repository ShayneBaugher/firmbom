"""AUTOSAR ARXML implementation descriptions: module inventory with versions."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.arxml import implementations
from firmbom.scan import scan

ARXML = """<?xml version="1.0" encoding="UTF-8"?>
<AUTOSAR xmlns="http://autosar.org/schema/r4.0">
 <AR-PACKAGES><AR-PACKAGE><SHORT-NAME>AcmeBsw</SHORT-NAME><ELEMENTS>
  <BSW-IMPLEMENTATION UUID="1">
   <SHORT-NAME>CanIf_Impl</SHORT-NAME>
   <CODE-DESCRIPTORS><CODE><SHORT-NAME>Code</SHORT-NAME></CODE></CODE-DESCRIPTORS>
   <PROGRAMMING-LANGUAGE>C</PROGRAMMING-LANGUAGE>
   <SW-VERSION>6.4.0</SW-VERSION>
   <VENDOR-ID>9999</VENDOR-ID>
   <AR-RELEASE-VERSION>4.3.1</AR-RELEASE-VERSION>
   <BEHAVIOR-REF DEST="BSW-INTERNAL-BEHAVIOR">/AcmeBsw/CanIf/CanIfBehavior</BEHAVIOR-REF>
  </BSW-IMPLEMENTATION>
  <SWC-IMPLEMENTATION UUID="2">
   <SHORT-NAME>BrakeCtrl_Impl</SHORT-NAME>
   <SW-VERSION>2.1.7</SW-VERSION>
   <VENDOR-ID>9999</VENDOR-ID>
  </SWC-IMPLEMENTATION>
 </ELEMENTS></AR-PACKAGE></AR-PACKAGES>
</AUTOSAR>
"""


def test_implementations():
    recs = implementations(ARXML)
    assert [(r["kind"], r["short-name"], r.get("sw-version")) for r in recs] == [
        ("bsw", "CanIf_Impl", "6.4.0"), ("swc", "BrakeCtrl_Impl", "2.1.7")]
    assert recs[0]["ar-release-version"] == "4.3.1" and recs[0]["behavior"] == "CanIfBehavior"


def test_scan(tmp_path: Path):
    d = tmp_path / "ecu"
    d.mkdir()
    (d / "AcmeBsw.arxml").write_text(ARXML, encoding="utf-8")
    r = scan(d, tmp_path / "w", isolate=False)
    by = {c.name: c for c in r.components}
    assert by["CanIf_Impl"].version == "6.4.0" and by["CanIf_Impl"].properties["firmbom:autosar_vendor_id"] == "9999"
    assert by["BrakeCtrl_Impl"].type == "application"


def test_hostile_is_linear_and_unclosed_kind_does_not_hide_others():
    import time
    hostile = "<BSW-IMPLEMENTATION>" * 200_000 + "<SHORT-NAME" * 100_000
    t0 = time.perf_counter()
    assert implementations(hostile) == []
    assert time.perf_counter() - t0 < 3.0
    mixed = "<BSW-IMPLEMENTATION><SHORT-NAME>Open</SHORT-NAME>" + ARXML.split("<AR-PACKAGES>", 1)[1].split(
        "<BSW-IMPLEMENTATION", 1)[0] + "<SWC-IMPLEMENTATION><SHORT-NAME>Swc</SHORT-NAME></SWC-IMPLEMENTATION>"
    assert [r["short-name"] for r in implementations(mixed)] == ["Swc"]