"""A2L, ARXML, MDF 4 attachments and DCM (auto2_calib)."""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto2"


def run(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def info(t) -> dict:
    return t.nodes[0].meta.get("format_info", {})


def kid(t, name: str):
    return next(n for n in t.nodes if n.path.rsplit("/", 1)[-1] == name)


def text(t, name: str) -> list[str]:
    return t.blob_path(kid(t, name)).read_text().splitlines()


# -- A2L ------------------------------------------------------------------------------------------------------------

def test_a2l_specification_example(tmp_path):
    t = run(tmp_path, (FIX / "engine_ecu.a2l").read_bytes(), "engine.a2l")
    i = info(t)
    assert t.nodes[0].fmt == "a2l" and i["a2l_project"] == "ENGINE_ECU" and i["a2l_asap2_version"] == "1.61"
    assert i["a2l_modules"] == ["DIM"] and i["a2l_ecu"] == "Engine control" and i["a2l_cpu_type"] == "Intel 0815"
    assert i["a2l_items"]["CHARACTERISTIC"] == 2 and i["a2l_items"]["MEASUREMENT"] == 3
    # the addresses sit after a comment in the file; comments are skipped
    assert text(t, "symbols.txt")[:2] == ["CHARACTERISTIC\tKI\tVALUE\t0x0408", "CHARACTERISTIC\tPUMCD\tMAP\t0x7140"]


def test_a2l_measurement_address_and_hostile(tmp_path):
    a = ('ASAP2_VERSION 1 71\n/begin PROJECT P ""\n/begin MODULE M ""\n/begin MEASUREMENT speed "v" UWORD conv 1 0 0 255\n'
         "ECU_ADDRESS 0x20001000\n/end MEASUREMENT\n/end MODULE\n/end PROJECT\n")
    t = run(tmp_path / "a", a.encode(), "a.a2l")
    assert text(t, "symbols.txt") == ["MEASUREMENT\tspeed\t\t0x20001000"]
    for k, bad in enumerate((a[:60], "/begin PROJECT " * 5000, "/* only a comment */" * 100, "\x00" * 500)):
        run(tmp_path / f"h{k}", bad.encode(), "h.a2l")  # must not raise
    t = run(tmp_path / "c", b"/* c file */\nint main(void) { return 0; }\n" * 50, "x.c")
    assert t.nodes[0].fmt != "a2l"


# -- ARXML ----------------------------------------------------------------------------------------------------------

def test_arxml_components(tmp_path):
    t = run(tmp_path / "a", (FIX / "timer.arxml").read_bytes(), "t.arxml")
    assert t.nodes[0].fmt == "arxml" and info(t)["arxml_schema"] == "r4.0"
    assert text(t, "components.txt") == ["APPLICATION-SW-COMPONENT-TYPE\t/ComponentTypes/TimerComponent",
                                        "SWC-IMPLEMENTATION\t/ComponentTypes/TimerComponent_Implementation"]
    t = run(tmp_path / "b", (FIX / "composition.arxml").read_bytes(), "c.arxml")
    assert text(t, "components.txt") == ["COMPOSITION-SW-COMPONENT-TYPE\t/ComponentTypes/CompositionComponent"]


def test_arxml_bsw_implementation_versions_and_nested_packages(tmp_path):
    x = ('<?xml version="1.0"?><AUTOSAR xmlns="http://autosar.org/schema/r4.0"><AR-PACKAGES><AR-PACKAGE>'
         "<SHORT-NAME>Acme</SHORT-NAME><AR-PACKAGES><AR-PACKAGE><SHORT-NAME>Bsw</SHORT-NAME><ELEMENTS>"
         "<BSW-MODULE-DESCRIPTION><SHORT-NAME>Can</SHORT-NAME></BSW-MODULE-DESCRIPTION>"
         "<BSW-IMPLEMENTATION><SHORT-NAME>Can_Impl</SHORT-NAME><SW-VERSION>4.2.1</SW-VERSION><VENDOR-ID>99</VENDOR-ID>"
         "<AR-RELEASE-VERSION>4.3.0</AR-RELEASE-VERSION></BSW-IMPLEMENTATION></ELEMENTS></AR-PACKAGE></AR-PACKAGES>"
         "</AR-PACKAGE></AR-PACKAGES></AUTOSAR>")
    t = run(tmp_path, x.encode(), "b.arxml")
    assert text(t, "components.txt") == [
        "BSW-MODULE-DESCRIPTION\t/Acme/Bsw/Can",
        "BSW-IMPLEMENTATION\t/Acme/Bsw/Can_Impl\tsw_version=4.2.1\tvendor_id=99\tar_release_version=4.3.0"]


def test_arxml_without_components_and_truncation(tmp_path):
    t = run(tmp_path / "a", b'<?xml version="1.0"?><AUTOSAR xmlns="http://autosar.org/schema/r4.0"><AR-PACKAGES/></AUTOSAR>',
            "e.arxml")
    # a complete skeleton is opened empty (round 7); only a cut document is "not this format"
    assert t.nodes[0].fmt == "arxml" and t.nodes[0].meta["format_info"]["opened_empty"] is True
    good = (FIX / "timer.arxml").read_bytes()
    for k, cut in enumerate((300, len(good) // 2, len(good) - 10)):
        run(tmp_path / f"c{k}", good[:cut], "c.arxml")
    run(tmp_path / "u", b"<AUTOSAR>" + b"<AR-PACKAGE>" * 20000, "u.arxml")


# -- MDF 4 ----------------------------------------------------------------------------------------------------------

def test_mdf4_attachments_match_asammdf(tmp_path):
    t = run(tmp_path, (FIX / "acme.mf4").read_bytes(), "log.mf4")
    i = info(t)
    assert t.nodes[0].fmt == "mdf4" and i["mdf_version"] == "4.10" and i["mdf_attachments"] == 2
    assert i["mdf_finalized"] == "yes" and i["mdf_program"]
    assert t.blob_path(kid(t, "engine_ecu.a2l")).read_bytes() == (FIX / "engine_ecu.a2l").read_bytes()
    assert t.blob_path(kid(t, "note.txt")).read_bytes() == b"Acme raw note " * 40
    # the extracted A2L is itself opened as an A2L
    assert any(n.fmt == "a2l" for n in t.nodes)


def mf4_with_attachment(payload: bytes, *, compress: bool, md5_ok: bool = True, orig: int | None = None,
                        emb_extra: int = 0) -> bytes:
    """A hand-built MDF 4.10 file: id block, ##HD, one ##AT with name, mime and data."""
    stored = zlib.compress(payload) if compress else payload

    def tx(s: str) -> bytes:
        b = s.encode() + b"\0"
        b += b"\0" * (-len(b) % 8)
        return b"##TX" + bytes(4) + struct.pack("<QQ", 24 + len(b), 0) + b
    hd_pos, hd_len = 64, 24 + 48 + 56
    name_pos = hd_pos + hd_len
    name_b = tx("C:\\logs\\cal.a2l")
    mime_pos = name_pos + len(name_b)
    mime_b = tx("text/plain")
    at_pos = mime_pos + len(mime_b)
    md5 = hashlib.md5(payload).digest() if md5_ok else bytes(16)
    flags = 1 | (2 if compress else 0) | 4
    at_data = (struct.pack("<HHI", flags, 0, 0) + md5 + struct.pack("<QQ", len(payload) if orig is None else orig,
                                                                     len(stored) + emb_extra) + stored)
    at_len = 24 + 32 + len(at_data)
    at = b"##AT" + bytes(4) + struct.pack("<QQ", at_len, 4) + struct.pack("<4Q", 0, name_pos, mime_pos, 0) + at_data
    hd = b"##HD" + bytes(4) + struct.pack("<QQ", hd_len, 6) + struct.pack("<6Q", 0, 0, 0, at_pos, 0, 0) + bytes(56)
    ident = b"MDF     " + b"4.10    " + b"AcmeLog " + bytes(4) + struct.pack("<H", 410) + bytes(30) + bytes(4)
    ident = ident[:60] + struct.pack("<HH", 0, 0) if len(ident) >= 64 else ident + bytes(64 - len(ident))
    return ident + hd + name_b + mime_b + at


def test_mdf4_handbuilt_attachment_checks(tmp_path):
    data = b"ASAP2_VERSION 1 71 payload " * 30
    for name, comp in (("plain", False), ("zlib", True)):
        t = run(tmp_path / name, mf4_with_attachment(data, compress=comp), "x.mf4")
        assert t.blob_path(kid(t, "cal.a2l")).read_bytes() == data, name
        assert kid(t, "cal.a2l").meta["mdf_md5"] == "verified" and kid(t, "cal.a2l").meta["mdf_mime"] == "text/plain"
    for name, kw in {"md5": {"md5_ok": False}, "orig": {"orig": 7}, "emb": {"emb_extra": 100000}}.items():
        t = run(tmp_path / name, mf4_with_attachment(data, compress=True, **kw), "y.mf4")
        assert not any(n.path.endswith("cal.a2l") for n in t.nodes), name
        assert t.nodes[0].meta["warnings"], name


def test_mdf4_hostile(tmp_path):
    good = mf4_with_attachment(b"x" * 500, compress=True)
    for k, cut in enumerate((50, 70, 150, len(good) - 20)):
        run(tmp_path / str(k), good[:cut], "z.mf4")
    loop = bytearray(good)  # the attachment chain points back at itself
    at_pos = len(good) - (24 + 32 + 40 + len(zlib.compress(b"x" * 500)))
    struct.pack_into("<Q", loop, at_pos + 24, at_pos)
    run(tmp_path / "loop", bytes(loop), "l.mf4")
    # an attachment that inflates far beyond its declared size is cut at that size and rejected
    t = run(tmp_path / "bomb", mf4_with_attachment(bytes(5_000_000), compress=True, orig=100), "b.mf4")
    assert not any(n.path.endswith("cal.a2l") for n in t.nodes) and any("original_size" in w for w in t.nodes[0].meta["warnings"])

# -- DCM ------------------------------------------------------------------------------------------------------------

def test_dcm_parameters(tmp_path):
    d = ('* comment\nKONSERVIERUNG_FORMAT 2.0\n\nFESTWERT K_a\n  WERT 1.5\nEND\n\nKENNLINIE KL_b 4\n  ST/X 1 2 3 4\nEND\n'
         "FESTWERT K_c\n  WERT 7\nEND\n")
    t = run(tmp_path, d.encode(), "p.dcm")
    assert t.nodes[0].fmt == "dcm" and info(t)["dcm_format"] == "2.0" and info(t)["dcm_items"] == {"FESTWERT": 2,
                                                                                                    "KENNLINIE": 1}
    assert text(t, "parameters.txt") == ["FESTWERT\tK_a", "KENNLINIE\tKL_b", "FESTWERT\tK_c"]
    t = run(tmp_path / "n", b"* just a comment\n* nothing else\n" * 20, "q.dcm")
    assert t.nodes[0].fmt != "dcm"
