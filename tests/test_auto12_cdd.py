"""CANdela CDD listing (auto12_cdd). The full public samples were compared with cantools in WSL (fixtures README)."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto12" / "cdd"


def run(tmp_path: Path, data: bytes, name: str = "x.cdd"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def member(t, name: str) -> str:
    return t.blob_path(next(n for n in t.nodes if n.path.endswith("/" + name))).read_text()


def test_variants_and_instances(tmp_path):
    t = run(tmp_path, (FIX / "acme.cdd").read_bytes())
    info = t.nodes[0].meta["format_info"]
    assert t.nodes[0].fmt == "cdd" and info["cdd_dtd_version"] == "2.0.5" and info["cdd_languages"] == "(en-US,de-DE)"
    assert info["cdd_variants"] == 1 and info["cdd_diag_instances"] == 3 and info["cdd_diagclass"] == 2
    assert member(t, "variants.txt").splitlines() == ["_0x1\t_0x2\tBase_Variant\tBase Variant"]
    assert member(t, "diag.txt").splitlines() == [
        "Base_Variant\tSessions\tDefaultSession\tDefault Session",
        "Base_Variant\tSessions\tProgrammingSession\tProgramming Session",
        "Base_Variant\tIDENTIFICATION\tSerial_Number\tSerial Number"]


def test_refusals_and_lookalikes(tmp_path):
    raw = (FIX / "acme.cdd").read_bytes()
    t = run(tmp_path / "a", raw.replace(b"SYSTEM 'candela.dtd'", b"SYSTEM 'candela.dtd' [<!ENTITY x 'y'>]"))
    assert "entity" in t.nodes[0].meta["unextracted"] and len(t.nodes) == 1
    t = run(tmp_path / "b", raw[:len(raw) // 2])
    assert t.nodes[0].fmt == "cdd" and "not well-formed" in t.nodes[0].meta["unextracted"]
    t = run(tmp_path / "c", b"<?xml version='1.0'?><CANDELAX><a/></CANDELAX>")
    assert t.nodes[0].fmt != "cdd"
    t = run(tmp_path / "d", b"<?xml version='1.0'?><CANDELA dtdvers='1'><ECUDOC/></CANDELA>")
    assert t.nodes[0].fmt == "cdd" and t.nodes[0].meta["format_info"]["opened_empty"]
