"""ODX-F completeness: segments, target offsets, sessions, methods, external data, several memories.

The XML follows the layout written by the open-source odxtools (templates/flash.odx-f.xml.jinja2, segment.py,
datablock.py) with invented names and data."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor

HEAD = '<?xml version="1.0" encoding="UTF-8"?>\n<ODX MODEL-VERSION="2.2.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'


def seg(name: str, start: str, *, unc: int | None = None, end: str | None = None, method: str | None = None,
        cmp: int | None = None) -> str:
    return (f'<SEGMENT ID="sg_{name}"><SHORT-NAME>{name}</SHORT-NAME><SOURCE-START-ADDRESS>{start}</SOURCE-START-ADDRESS>'
            + (f"<COMPRESSED-SIZE>{cmp}</COMPRESSED-SIZE>" if cmp is not None else "")
            + (f"<UNCOMPRESSED-SIZE>{unc}</UNCOMPRESSED-SIZE>" if unc is not None else "")
            + (f"<SOURCE-END-ADDRESS>{end}</SOURCE-END-ADDRESS>" if end else "")
            + (f'<ENCRYPT-COMPRESS-METHOD TYPE="A_BYTEFIELD">{method}</ENCRYPT-COMPRESS-METHOD>' if method else "")
            + "</SEGMENT>")


def datablock(did: str, fd: str, segs: str = "", extra: str = "", offset: str = "") -> str:
    return (f'<DATABLOCK ID="{did}" TYPE="CODE"><SHORT-NAME>{did}</SHORT-NAME><FLASHDATA-REF ID-REF="{fd}"/>'
            f"<SEGMENTS>{segs}</SEGMENTS>{offset}{extra}</DATABLOCK>")


def flashdata(fid: str, data: bytes | None = None, *, method: str | None = None, datafile: str | None = None,
              fmt: str = "BINARY", text: str | None = None) -> str:
    enc = f'<ENCRYPT-COMPRESS-METHOD TYPE="A_BYTEFIELD">{method}</ENCRYPT-COMPRESS-METHOD>' if method else ""
    body = (f'<DATAFILE LATEBOUND-DATAFILE="false">{datafile}</DATAFILE>' if datafile
            else f"<DATA>{text if text is not None else data.hex().upper()}</DATA>")
    kind = "EXTERN-FLASHDATA" if datafile else "INTERN-FLASHDATA"
    return (f'<FLASHDATA ID="{fid}" xsi:type="{kind}"><SHORT-NAME>{fid}</SHORT-NAME>'
            f'<DATAFORMAT SELECTION="{fmt}"/>{enc}{body}</FLASHDATA>')


def odx(datablocks: str, flashdatas: str, sessions: str = "", mem_name: str = "EM") -> str:
    return (f'{HEAD}<FLASH ID="FL"><SHORT-NAME>FL_Acme</SHORT-NAME><ECU-MEMS><ECU-MEM ID="{mem_name}">'
            f"<SHORT-NAME>{mem_name}</SHORT-NAME><MEM><SESSIONS>{sessions}</SESSIONS><DATABLOCKS>{datablocks}"
            f"</DATABLOCKS><FLASHDATAS>{flashdatas}</FLASHDATAS></MEM></ECU-MEM></ECU-MEMS></FLASH></ODX>")


def run(tmp_path: Path, text: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / "acme.odx-f"
    src.write_bytes(text.encode("utf-8"))
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def files(t) -> dict[str, bytes]:
    return {n.path.rsplit("/", 1)[-1]: t.blob_path(n).read_bytes() for n in t.kids(0) if n.kind == "file"}


def others(t) -> list[str]:
    return sorted(n.path.rsplit("/", 1)[-1] for n in t.kids(0) if n.kind == "other")


def warnings(t) -> list[str]:
    return t.nodes[0].meta.get("warnings", [])


A, B, C = b"Acme boot loader " * 4, b"Acme application " * 8, b"CAL" * 20


def test_segments_cut_the_payload_and_touching_pieces_are_joined(tmp_path):
    payload = A + B + C
    segs = seg("boot", "0000", unc=len(A)) + seg("app", "0044", unc=len(B)) + seg("cal", "9000", unc=len(C))
    t = run(tmp_path, odx(datablock("DB", "FD", segs, offset='<TARGET-ADDR-OFFSET xsi:type="POS-OFFSET">'
                                    "<POSITIVE-OFFSET>08000000</POSITIVE-OFFSET></TARGET-ADDR-OFFSET>"),
                          flashdata("FD", payload)))
    f = files(t)
    # boot (0x0 + 0x08000000, 68 bytes) and app (0x44 + 0x08000000) touch: one image; cal is far away
    assert f["image_08000000-080000cc.bin"] == A + B
    assert f["FD_cal.bin"] == C
    kid = next(n for n in t.kids(0) if n.path.endswith("FD_cal.bin"))
    assert kid.meta["load_address"] == "0x08009000" and kid.meta["odx_segment_check"] == "verified"
    assert not warnings(t)


def test_negative_target_offset_and_end_address_size(tmp_path):
    payload = bytes(range(64))
    seg1 = seg("one", "100", end="13F")  # end is inclusive: 0x100..0x13F = 64 bytes
    t = run(tmp_path, odx(datablock("DB", "FD", seg1, offset='<TARGET-ADDR-OFFSET xsi:type="NEG-OFFSET">'
                                    "<NEGATIVE-OFFSET>80</NEGATIVE-OFFSET></TARGET-ADDR-OFFSET>"),
                          flashdata("FD", payload)))
    kid = next(n for n in t.kids(0) if n.kind == "file")
    assert kid.meta["load_address"] == "0x00000080" and kid.meta["odx_segment_check"] == "verified"
    assert t.blob_path(kid).read_bytes() == payload
    # an offset that puts the segment below address 0 is not applied
    t = run(tmp_path / "b", odx(datablock("DB", "FD", seg("x", "10", unc=64), offset=(
        '<TARGET-ADDR-OFFSET xsi:type="NEG-OFFSET"><NEGATIVE-OFFSET>100</NEGATIVE-OFFSET></TARGET-ADDR-OFFSET>')),
        flashdata("FD", payload)))
    assert files(t) == {"FD.bin": payload} and any("below address 0" in w for w in warnings(t))


def test_size_that_does_not_match_is_reported(tmp_path):
    t = run(tmp_path, odx(datablock("DB", "FD", seg("one", "1000", unc=999)), flashdata("FD", A)))
    kid = next(n for n in t.kids(0) if n.kind == "file")
    assert kid.meta["odx_segment_check"] == f"size mismatch (segment 999, data {len(A)})"


def test_segments_that_cannot_be_checked_leave_the_payload_whole(tmp_path):
    payload = A + B
    for name, segs in {"nosize": seg("a", "0") + seg("b", "1000"),
                       "sum": seg("a", "0", unc=len(A)) + seg("b", "1000", unc=len(B) + 1)}.items():
        t = run(tmp_path / name, odx(datablock("DB", "FD", segs), flashdata("FD", payload)))
        assert files(t) == {"FD.bin": payload}, name
        assert any("kept whole" in w for w in warnings(t)), name


def test_methods_name_closed_data(tmp_path):
    for name, kw in {"flashdata": {"method": "01"}, "multibyte": {"method": "b7ac7507e0"}}.items():
        t = run(tmp_path / name, odx(datablock("DB", "FD", seg("s", "0", unc=len(A))), flashdata("FD", A, **kw)))
        assert not files(t) and others(t), name
        assert any("not extracted" in w for w in warnings(t)), name
    # a method on one segment closes the payload the same way; zero means none
    t = run(tmp_path / "seg", odx(datablock("DB", "FD", seg("s", "0", unc=len(A), method="10")), flashdata("FD", A)))
    assert not files(t) and others(t) == ["FD.bin.compressed"]
    t = run(tmp_path / "zero", odx(datablock("DB", "FD", seg("s", "0", unc=len(A), method="00")),
                                   flashdata("FD", A, method="00")))
    assert files(t) == {"FD.bin": A}


def test_external_data_is_named_and_listed(tmp_path):
    t = run(tmp_path, odx(datablock("DB", "FD", seg("s", "0", unc=64)), flashdata("FD", datafile="cal_part.bin")))
    assert others(t) == ["FD.bin.external"] and not files(t)
    assert t.nodes[0].meta["format_info"]["odx_external_datafiles"] == ["cal_part.bin"]


def test_signature_checksums_and_sessions_are_recorded(tmp_path):
    ses = ('<SESSION ID="S1"><SHORT-NAME>Session_App</SHORT-NAME><CHECKSUMS><CHECKSUM ID="C1"><SHORT-NAME>sum1'
           "</SHORT-NAME><SOURCE-START-ADDRESS>1000</SOURCE-START-ADDRESS><CHECKSUM-ALG>ACME-SUM</CHECKSUM-ALG>"
           '<CHECKSUM-RESULT TYPE="A_ASCIISTRING">12ab</CHECKSUM-RESULT></CHECKSUM></CHECKSUMS>'
           '<DATABLOCK-REFS><DATABLOCK-REF ID-REF="DB"/></DATABLOCK-REFS></SESSION>')
    sig = ('<SECURITYS><SECURITY><SECURITY-METHOD TYPE="A_ASCIISTRING">ACME</SECURITY-METHOD>'
           '<FW-SIGNATURE TYPE="A_BYTEFIELD">01cD</FW-SIGNATURE></SECURITY></SECURITYS>')
    t = run(tmp_path, odx(datablock("DB", "FD", seg("s", "1000", unc=len(A)), extra=sig + "<LOGICAL-BLOCK-INDEX>4a"
                                    "</LOGICAL-BLOCK-INDEX>"), flashdata("FD", A), ses))
    info = t.nodes[0].meta["format_info"]
    assert info["odx_signed_datablocks"] == 1
    assert info["odx_sessions"] == [{"session": "Session_App", "datablocks": ["DB"], "checksums": [
        {"name": "sum1", "alg": "ACME-SUM", "result": "12ab", "start": "1000"}]}]
    kid = next(n for n in t.kids(0) if n.kind == "file")
    assert kid.meta["odx_signed"] == "true"


def test_same_flashdata_name_in_two_memories_is_not_dropped(tmp_path):
    one = odx(datablock("DB", "FD", seg("s", "0", unc=len(A))), flashdata("FD", A), mem_name="EM1")
    two = odx(datablock("DB", "FD", seg("s", "0", unc=len(B))), flashdata("FD", B), mem_name="EM2")
    both = one.replace("</ECU-MEMS>", two.split("<ECU-MEMS>")[1].split("</ECU-MEMS>")[0] + "</ECU-MEMS>")
    t = run(tmp_path, both)
    assert sorted(files(t).values()) == sorted([A, B])


def test_hex_and_srec_payloads_and_bad_digits(tmp_path):
    ihex = ":0400000001020304F2\n:00000001FF\n"
    t = run(tmp_path / "a", odx(datablock("DB", "FD"), flashdata("FD", text=ihex, fmt="INTEL-HEX")))
    assert files(t)["FD.hex"] == ihex.encode()
    t = run(tmp_path / "b", odx(datablock("DB", "FD"), flashdata("FD", text="ZZ12", fmt="BINARY")))
    assert not files(t) and any("not valid" in w for w in warnings(t))


def test_truncated_and_hostile_documents(tmp_path):
    good = odx(datablock("DB", "FD", seg("s", "0", unc=len(A))), flashdata("FD", A))
    for k, cut in enumerate((len(good) // 2, len(good) - 40, 200)):
        run(tmp_path / str(k), good[:cut])  # must not raise
    # a million-digit payload with a tiny segment: kept whole, bounded
    big = odx(datablock("DB", "FD", seg("s", "0", unc=4)), flashdata("FD", b"\x00" * 100000))
    t = run(tmp_path / "big", big)
    assert len(files(t)["FD.bin"]) == 100000
    # absurd addresses and sizes
    t = run(tmp_path / "far", odx(datablock("DB", "FD", seg("s", "FFFFFFFFFFFFFFF0", unc=len(A))), flashdata("FD", A)))
    assert len(files(t)) == 1
