"""ODX-D services and DTC listings (extension of auto2_odx)."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto2"

ODX_D = b"""<?xml version="1.0" encoding="UTF-8"?>
<ODX MODEL-VERSION="2.2.0"><DIAG-LAYER-CONTAINER ID="DLC_acme"><SHORT-NAME>acme</SHORT-NAME>
<BASE-VARIANTS><BASE-VARIANT ID="BV_1"><SHORT-NAME>acme_base</SHORT-NAME>
<DIAG-COMMS>
<DIAG-SERVICE ID="DS_1" SEMANTIC="SESSION"><SHORT-NAME>start_session</SHORT-NAME></DIAG-SERVICE>
<DIAG-SERVICE ID="DS_2"><SHORT-NAME>read_vin</SHORT-NAME></DIAG-SERVICE>
</DIAG-COMMS>
<DIAG-DATA-DICTIONARY-SPEC><DTC-DOPS><DTC-DOP ID="DD_1"><SHORT-NAME>dtcs</SHORT-NAME><DTCS>
<DTC ID="DTC_1"><SHORT-NAME>OverTemp</SHORT-NAME><TROUBLE-CODE>4660</TROUBLE-CODE><DISPLAY-TROUBLE-CODE>P1234</DISPLAY-TROUBLE-CODE></DTC>
<DTC ID="DTC_2"><SHORT-NAME>NoSignal</SHORT-NAME><TROUBLE-CODE>22136</TROUBLE-CODE></DTC>
</DTCS></DTC-DOP></DTC-DOPS></DIAG-DATA-DICTIONARY-SPEC>
</BASE-VARIANT></BASE-VARIANTS></DIAG-LAYER-CONTAINER></ODX>
"""


def run(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def kid(t, name: str):
    return next(n for n in t.nodes if n.path.rsplit("/", 1)[-1] == name)


def test_services_and_dtcs_are_listed(tmp_path):
    t = run(tmp_path, ODX_D, "acme.odx-d")
    assert t.nodes[0].fmt == "odx-doc" and t.nodes[0].meta["format_info"]["odx_dtcs"] == 2
    assert t.blob_path(kid(t, "services.txt")).read_text().splitlines() == [
        "acme_base\tstart_session\tSESSION\t\t", "acme_base\tread_vin\t\t\t"]
    assert t.blob_path(kid(t, "dtcs.txt")).read_text().splitlines() == [
        "acme_base\tOverTemp\t4660\tP1234\tdtcs\t\t\t\t", "acme_base\tNoSignal\t22136\t\tdtcs\t\t\t\t"]  # + DTC-DOP, bits, level, temporary, text (auto14)


def test_services_equal_odxtools_on_the_public_sample(tmp_path):
    """The (layer, service, semantic) rows equal odxtools 10.x listing of somersault.pdx (own services per layer)."""
    t = run(tmp_path, (FIX / "somersault.pdx").read_bytes(), "somersault.pdx")
    rows = ["\t".join(r.split("\t")[:3]) for r in t.blob_path(kid(t, "services.txt")).read_text().splitlines()]  # request and response prefixes: test_auto13_odx
    assert rows == [
        "somersault_base_variant\tsession_start\tSESSION", "somersault_base_variant\tsession_stop\tSESSION",
        "somersault_base_variant\ttester_present\tTESTERPRESENT", "somersault_base_variant\tset_operation_params\tFUNCTION",
        "somersault_base_variant\tdo_forward_flips\tFUNCTION", "somersault_base_variant\tdo_backward_flips\tFUNCTION",
        "somersault_base_variant\treport_status\tCURRENTDATA", "somersault_base_variant\tschroedinger\tROUTINE",
        "somersault_assiduous\theadstand\t"]


def test_truncated_odx_d_does_not_crash(tmp_path):
    t = run(tmp_path, ODX_D[:700], "cut.odx-d")
    assert t.nodes[0].fmt in ("odx-doc", "text", "xml") or t.nodes[0].meta
