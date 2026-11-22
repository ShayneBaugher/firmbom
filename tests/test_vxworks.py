"""VxWorks images: WIND kernel, network stack, WDB agent and network services."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.vxworks import vxworks_facts
from firmbom.scan import scan

STRINGS = ["VxWorks 6.9", "WIND version 2.13", "tRootTask", "tExcTask", "tLogTask", "tShell0", "taskSpawn failed",
           "ipnet_start", "ipcom_tickd", "tNet0", "tWdbTask", "tTelnetd", "tFtpdTask", "usrRoot: no memory"]


def test_facts():
    p = vxworks_facts(STRINGS)
    assert p["firmbom:vxworks_wind_version"] == "2.13"
    assert p["firmbom:vxworks_network_stack"].startswith("IPnet")
    assert p["firmbom:vxworks_services"] == "FTP server, target shell, telnet server"
    assert p["firmbom:vxworks_wdb_agent"] == "present"
    assert "WDB target agent" in p["firmbom:vxworks_findings"] and "telnet server" in p["firmbom:vxworks_findings"]


def test_not_vxworks_without_kernel_markers():
    assert vxworks_facts(["VxWorks compatible driver", "ipnet", "ipcom_x"]) is None


def test_bsd_stack():
    p = vxworks_facts(["VxWorks 5.5", "tRootTask", "tExcTask", "tNetTask", "usrNetInit", "netLibInit"])
    assert p["firmbom:vxworks_network_stack"].startswith("BSD")
    assert "firmbom:vxworks_findings" not in p


def test_scan(tmp_path: Path):
    blob = bytearray(b"\xa5" * (96 << 10))
    pos = 4096
    for s in STRINGS:
        b = s.encode() + b"\x00"
        blob[pos:pos + len(b)] = b
        pos += len(b) + 16
    img = tmp_path / "vxWorks.bin"
    img.write_bytes(bytes(blob))
    r = scan(img, tmp_path / "w", isolate=False)
    vx = [c for c in r.components if c.name == "vxworks"]
    assert len(vx) == 1 and vx[0].version == "6.9", [(c.name, c.version) for c in r.components]
    assert vx[0].properties["firmbom:vxworks_wdb_agent"] == "present"
    assert any(c.name == "ipnet" for c in r.components)
