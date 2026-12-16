"""ASAM ODX-F: flash sessions become components, internal flash data is unpacked and analysed."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from firmbom.extract.handlers.odx import decode, parse_flash
from firmbom.scan import scan

from test_raw_arch import cm_table

APP = cm_table(irqs=20)[:256]


def odx(app_hex: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<ODX MODEL-VERSION="2.2.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
 <FLASH ID="FL_1"><SHORT-NAME>FL_AcmeBrake</SHORT-NAME>
  <ADMIN-DATA><DOC-REVISIONS><DOC-REVISION><REVISION-LABEL>3.1</REVISION-LABEL></DOC-REVISION></DOC-REVISIONS></ADMIN-DATA>
  <ECU-MEMS><ECU-MEM ID="EM_1"><SHORT-NAME>EM_AcmeBrake</SHORT-NAME><MEM>
   <SESSIONS>
    <SESSION ID="S_APP"><SHORT-NAME>Session_Application</SHORT-NAME><LONG-NAME>Acme brake application</LONG-NAME>
     <EXPECTED-IDENTS><EXPECTED-IDENT ID="EI1"><SHORT-NAME>HW_Part</SHORT-NAME>
      <IDENT-VALUES><IDENT-VALUE TYPE="A_ASCIISTRING">HW-1234</IDENT-VALUE></IDENT-VALUES></EXPECTED-IDENT></EXPECTED-IDENTS>
     <DATABLOCK-REFS><DATABLOCK-REF ID-REF="DB_APP"/><DATABLOCK-REF ID-REF="DB_CAL"/></DATABLOCK-REFS>
    </SESSION>
   </SESSIONS>
   <DATABLOCKS>
    <DATABLOCK ID="DB_APP" TYPE="CODE"><SHORT-NAME>DB_App</SHORT-NAME><FLASHDATA-REF ID-REF="FD_APP"/>
     <SEGMENTS><SEGMENT ID="SG1"><SHORT-NAME>Seg1</SHORT-NAME><SOURCE-START-ADDRESS>08000000</SOURCE-START-ADDRESS>
     </SEGMENT></SEGMENTS>
     <OWN-IDENTS><OWN-IDENT ID="OI1"><SHORT-NAME>SW_Version</SHORT-NAME>
      <IDENT-VALUE TYPE="A_ASCIISTRING">04.12.00</IDENT-VALUE></OWN-IDENT></OWN-IDENTS>
    </DATABLOCK>
    <DATABLOCK ID="DB_CAL" TYPE="DATA"><SHORT-NAME>DB_Cal</SHORT-NAME><FLASHDATA-REF ID-REF="FD_CAL"/></DATABLOCK>
   </DATABLOCKS>
   <FLASHDATAS>
    <FLASHDATA ID="FD_APP" xsi:type="INTERN-FLASHDATA"><SHORT-NAME>FD_App</SHORT-NAME>
     <DATAFORMAT SELECTION="BINARY"/><ENCRYPT-COMPRESS-METHOD TYPE="A_BYTEFIELD">00</ENCRYPT-COMPRESS-METHOD>
     <DATA>{app_hex}</DATA></FLASHDATA>
    <FLASHDATA ID="FD_CAL" xsi:type="EXTERN-FLASHDATA"><SHORT-NAME>FD_Cal</SHORT-NAME>
     <DATAFORMAT SELECTION="BINARY"/><ENCRYPT-COMPRESS-METHOD TYPE="A_BYTEFIELD">11</ENCRYPT-COMPRESS-METHOD>
     <DATAFILE LATEBOUND-DATAFILE="false">cal.bin</DATAFILE></FLASHDATA>
   </FLASHDATAS>
  </MEM></ECU-MEM></ECU-MEMS>
 </FLASH>
</ODX>
"""


def test_parse():
    info = parse_flash(odx(APP.hex()))
    assert info["flash"] == "FL_AcmeBrake" and info["revision"] == "3.1"
    mem = info["ecu_mems"][0]
    assert mem["sessions"][0]["datablocks"] == ["DB_APP", "DB_CAL"]
    db = mem["datablocks"]["DB_APP"]
    assert {k: db[k] for k in ("short", "type", "flashdata", "start", "own_idents")} == {
        "short": "DB_App", "type": "CODE", "flashdata": "FD_APP", "start": "08000000",
        "own_idents": [("SW_Version", "04.12.00")]}
    assert db["segments"][0]["start"] == 0x08000000 and db["target_offset"] == 0 and not db["signed"]
    assert decode(mem["flashdatas"]["FD_APP"]) == APP
    assert not mem["flashdatas"]["FD_CAL"]["intern"] and mem["flashdatas"]["FD_CAL"]["datafile"] == "cal.bin"
    assert parse_flash("<ODX><FLASHDATA-REF/></ODX>") is None


def test_hostile_is_linear():
    import time
    t0 = time.perf_counter()
    parse_flash("<ODX>" + "<FLASH>" + "<ECU-MEM>" * 50_000 + "<SESSION>" * 50_000)
    assert time.perf_counter() - t0 < 3.0


def test_scan_pdx(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.xml", "<CATALOG/>")
        z.writestr("acme_brake.odx-f", odx(APP.hex()))
        z.writestr("cal.bin", b"\x5a" * 512)
    pdx = tmp_path / "acme_brake.pdx"
    pdx.write_bytes(buf.getvalue())
    r = scan(pdx, tmp_path / "w", isolate=False)
    s = next(c for c in r.components if c.name == "Session_Application")
    assert s.version == "04.12.00" and s.type == "firmware" and s.description == "Acme brake application"
    assert s.properties["firmbom:odx_datablocks"] == "DB_App(CODE@0x08000000), DB_Cal(DATA)"
    assert s.properties["firmbom:odx_encrypted_or_compressed"] == "true"
    assert "HW_Part=HW-1234" in s.properties["firmbom:odx_idents"]
    assert sorted(f.rsplit("/", 1)[-1] for f in s.files) == ["FD_App.bin", "cal.bin"]
    assert r.root.properties["firmbom:cpu_architecture"] == "arm cortex-m (armv7-m)"
    assert r.root.properties["firmbom:load_address"] == "0x08000000"
