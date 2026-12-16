"""PDX packages and the other ODX document kinds. The public sample ``somersault.pdx`` (odxtools, MIT) is the reference."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.auto2_odx import parse_catalog

FIX = Path(__file__).parent / "fixtures" / "auto2"
HEAD = '<?xml version="1.0" encoding="UTF-8"?>\n<ODX MODEL-VERSION="2.2.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'


def run(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def kid(t, suffix: str):
    return next(n for n in t.nodes if n.path.endswith(suffix))


def zipped(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for k, v in members.items():
            z.writestr(k, v)
    return buf.getvalue()


def catalog(files: list[tuple[str, str]]) -> bytes:
    rows = "".join(f'<ABLOCK UPD="UNCHANGED"><SHORT-NAME>acme</SHORT-NAME><FILES><FILE MIME-TYPE="{m}">{n}</FILE></FILES>'
                   "</ABLOCK>" for n, m in files)
    return (f'<?xml version="1.0"?><CATALOG F-DTD-VERSION="ODX-2.2.0"><SHORT-NAME>acme_db</SHORT-NAME>'
            f"<ABLOCKS>{rows}</ABLOCKS></CATALOG>").encode()


# -- the public sample -----------------------------------------------------------------------------------------------

def test_somersault_pdx_catalogue_and_documents(tmp_path):
    t = run(tmp_path, (FIX / "somersault.pdx").read_bytes(), "somersault.pdx")
    root = t.nodes[0]
    assert root.fmt == "pdx" and root.meta["format_info"]["archive_kind"] == "pdx"
    info = root.meta["format_info"]
    assert info["pdx_catalog"] == "somersault_database"
    assert info["pdx_file_kinds"] == {"odx-c": 1, "odx-cs": 5, "odx-d": 1, "x-python": 1}
    assert "pdx_missing_files" not in info and "pdx_unlisted_files" not in info
    assert kid(t, "somersault.odx-d").meta["pdx_kind"] == "odx-d"
    # the documents are listed: layers of the diagnostic layer container (read independently with odxtools 11)
    layers = (t.blob_path(kid(t, "somersault.odx-d/layers.txt")).read_text().splitlines())
    # `odxtools list somersault.pdx` (odxtools 11, run in WSL) shows exactly these four layers and variant types
    assert [tuple(ln.split("\t")[:2]) for ln in layers] == [
        ("PROTOCOL", "somersault_protocol"), ("BASE-VARIANT", "somersault_base_variant"),
        ("ECU-VARIANT", "somersault_lazy"), ("ECU-VARIANT", "somersault_assiduous")]
    d = kid(t, "somersault.odx-d").meta["format_info"]
    assert d["odx_category"] == "DIAG-LAYER-CONTAINER" and d["odx_short_name"] == "somersault"
    assert d["odx_diag_services"] > 0
    cs = kid(t, "ISO_15765_2.odx-cs").meta["format_info"]
    assert cs["odx_category"] == "COMPARAM-SUBSET" and cs["odx_items"]["COMPARAM"] > 0


def test_catalogue_disagreeing_with_the_archive_is_reported(tmp_path):
    base = zipfile.ZipFile(FIX / "somersault.pdx")
    members = {n: base.read(n) for n in base.namelist()}
    del members["SAE_J2411_SWCAN.odx-cs"]
    del members["ISO_15765_3.odx-cs"]
    members["stray.bin"] = b"unlisted"
    t = run(tmp_path, zipped(members), "broken.pdx")
    info = t.nodes[0].meta["format_info"]
    assert info["pdx_unlisted_files"] == ["stray.bin"]
    assert sorted(info["pdx_missing_files"]) == ["ISO_15765_3.odx-cs", "SAE_J2411_SWCAN.odx-cs"]
    assert any("2 file(s) the catalogue lists" in w for w in t.nodes[0].meta["warnings"])


def test_a_zip_with_a_foreign_index_is_a_plain_zip(tmp_path):
    t = run(tmp_path, zipped({"index.xml": b"<html><body>acme</body></html>", "a.txt": b"x" * 200}), "site.zip")
    assert t.nodes[0].fmt == "zip"
    t = run(tmp_path / "b", zipped({"a.txt": b"x" * 200}), "plain.zip")
    assert t.nodes[0].fmt == "zip"


# -- flash data files of a package ---------------------------------------------------------------------------------

def odx_f(datafile: str, *, method: str = "00", late: bool = False, start: str = "08000000", size: int = 96) -> bytes:
    return (HEAD + f'<FLASH ID="FL"><SHORT-NAME>FL_Acme</SHORT-NAME><ECU-MEMS><ECU-MEM ID="EM"><SHORT-NAME>EM'
            f'</SHORT-NAME><MEM><SESSIONS/><DATABLOCKS><DATABLOCK ID="DB" TYPE="CODE"><SHORT-NAME>DB_App</SHORT-NAME>'
            f'<FLASHDATA-REF ID-REF="FD"/><SEGMENTS><SEGMENT ID="SG"><SHORT-NAME>app</SHORT-NAME>'
            f"<SOURCE-START-ADDRESS>{start}</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>{size}</UNCOMPRESSED-SIZE>"
            f'</SEGMENT></SEGMENTS></DATABLOCK></DATABLOCKS><FLASHDATAS><FLASHDATA ID="FD" xsi:type="EXTERN-FLASHDATA">'
            f'<SHORT-NAME>FD_App</SHORT-NAME><DATAFORMAT SELECTION="BINARY"/><ENCRYPT-COMPRESS-METHOD TYPE="A_BYTEFIELD">'
            f'{method}</ENCRYPT-COMPRESS-METHOD><DATAFILE LATEBOUND-DATAFILE="{"true" if late else "false"}">{datafile}'
            "</DATAFILE></FLASHDATA></FLASHDATAS></MEM></ECU-MEM></ECU-MEMS></FLASH></ODX>").encode()


def test_external_data_files_are_resolved_and_annotated(tmp_path):
    blob = bytes(range(96))
    pkg = zipped({"index.xml": catalog([("fw/acme.odx-f", "application/x-asam.odx.odx-f"),
                                        ("fw/app.bin", "application/octet-stream")]),
                  "fw/acme.odx-f": odx_f("app.bin"), "fw/app.bin": blob})
    t = run(tmp_path, pkg, "acme.pdx")
    k = kid(t, "fw/app.bin")
    assert k.meta["load_address"] == "0x08000000" and k.meta["odx_flashdata"] == "FD_App"
    assert k.meta["odx_segment_check"] == "verified" and k.meta["odx_datablock"] == "DB_App"
    assert t.blob_path(k).read_bytes() == blob
    assert t.nodes[0].meta["format_info"]["pdx_resolved_datafiles"] == 1


def test_closed_missing_and_latebound_data_files(tmp_path):
    cat = catalog([("acme.odx-f", "application/x-asam.odx.odx-f")])
    t = run(tmp_path / "closed", zipped({"index.xml": cat, "acme.odx-f": odx_f("app.bin", method="11"),
                                         "app.bin": b"\x99" * 96}), "a.pdx")
    k = kid(t, "app.bin")
    assert "encrypted" in k.meta["odx_closed"] and "load_address" not in k.meta
    assert any("not code" in w for w in t.nodes[0].meta["warnings"])
    t = run(tmp_path / "missing", zipped({"index.xml": cat, "acme.odx-f": odx_f("nope.bin")}), "b.pdx")
    assert t.nodes[0].meta["format_info"]["pdx_unresolved_datafiles"] == ["nope.bin"]
    assert any("not in the package" in w for w in t.nodes[0].meta["warnings"])
    t = run(tmp_path / "late", zipped({"index.xml": cat, "acme.odx-f": odx_f("nope.bin", late=True)}), "c.pdx")
    assert "pdx_unresolved_datafiles" not in t.nodes[0].meta["format_info"]
    # a size that disagrees with the description is reported, never trusted
    t = run(tmp_path / "size", zipped({"index.xml": cat, "acme.odx-f": odx_f("app.bin", size=50),
                                       "app.bin": b"\x01" * 96}), "d.pdx")
    assert kid(t, "app.bin").meta["odx_segment_check"].startswith("size mismatch")


# -- the other document kinds ------------------------------------------------------------------------------------

def doc(category: str, items: str = "") -> bytes:
    return (HEAD + f'<{category} ID="X"><SHORT-NAME>acme_doc</SHORT-NAME><LONG-NAME>Acme document</LONG-NAME>'
            f"{items}</{category}></ODX>").encode()


def test_every_document_category_is_listed(tmp_path):
    cases = {
        "DIAG-LAYER-CONTAINER": ('<ECU-VARIANTS><ECU-VARIANT ID="EV1"><SHORT-NAME>EV_Brake</SHORT-NAME>'
                                 '<DIAG-COMMS><DIAG-SERVICE ID="S1"><SHORT-NAME>s1</SHORT-NAME></DIAG-SERVICE>'
                                 "</DIAG-COMMS></ECU-VARIANT></ECU-VARIANTS>", "ECU-VARIANT", "odx-d"),
        "COMPARAM-SPEC": ('<PROT-STACKS><PROT-STACK ID="P1"><SHORT-NAME>ps</SHORT-NAME></PROT-STACK></PROT-STACKS>',
                          "PROT-STACK", "odx-c"),
        "COMPARAM-SUBSET": ('<COMPARAMS><COMPARAM ID="C1"><SHORT-NAME>CP_A</SHORT-NAME></COMPARAM></COMPARAMS>',
                            "COMPARAM", "odx-cs"),
        "VEHICLE-INFO-SPEC": ('<VEHICLE-INFORMATIONS><VEHICLE-INFORMATION ID="V1"><SHORT-NAME>VI_Acme</SHORT-NAME>'
                              "</VEHICLE-INFORMATION></VEHICLE-INFORMATIONS>", "VEHICLE-INFORMATION", "odx-v"),
        "ECU-CONFIG": ('<CONFIG-DATAS><CONFIG-DATA ID="CD1"><SHORT-NAME>cfg</SHORT-NAME></CONFIG-DATA></CONFIG-DATAS>',
                       "CONFIG-DATA", "odx-e"),
        "MULTIPLE-ECU-JOB-SPEC": ('<MULTIPLE-ECU-JOBS><MULTIPLE-ECU-JOB ID="J1"><SHORT-NAME>job</SHORT-NAME>'
                                  "</MULTIPLE-ECU-JOB></MULTIPLE-ECU-JOBS>", "MULTIPLE-ECU-JOB", "odx-m"),
        "FUNCTION-DICTIONARY": ('<FUNCTION-NODES><FUNCTION-NODE ID="F1"><SHORT-NAME>fn</SHORT-NAME></FUNCTION-NODE>'
                                "</FUNCTION-NODES>", "FUNCTION-NODE", "odx-fd"),
    }
    for category, (items, kind, ext) in cases.items():
        t = run(tmp_path / ext, doc(category, items), f"acme.{ext}")
        info = t.nodes[0].meta["format_info"]
        assert t.nodes[0].fmt == "odx-doc" and info["odx_category"] == category and info["odx_document"] == ext
        assert info["odx_short_name"] == "acme_doc" and info["odx_long_name"] == "Acme document"
        assert info["odx_items"] == {kind: 1}, category
        assert t.blob_path(kid(t, "layers.txt")).read_text().splitlines()[0].startswith(kind + "\t")


def test_hostile_documents(tmp_path):
    good = doc("DIAG-LAYER-CONTAINER", '<BASE-VARIANT ID="B"><SHORT-NAME>b</SHORT-NAME></BASE-VARIANT>')
    for k, cut in enumerate((len(good) // 2, 120, 60)):
        run(tmp_path / str(k), good[:cut], "x.odx-d")  # must not raise
    # thousands of unclosed layers: linear, bounded listing
    t = run(tmp_path / "many", HEAD.encode() + b"<DIAG-LAYER-CONTAINER>" + b"<BASE-VARIANT ID='b'>" * 50000, "y.odx-d")
    assert t.nodes[0].meta.get("format_info", {}).get("odx_items", {}).get("BASE-VARIANT", 0) == 0  # unclosed: none counted
    # an XML file that is not ODX is not claimed
    t = run(tmp_path / "x", b'<?xml version="1.0"?><note><to>acme</to></note>' * 3, "n.xml")
    assert t.nodes[0].fmt != "odx-doc"
    assert parse_catalog("<html/>") is None and parse_catalog("<CATALOG></CATALOG>")["files"] == []
