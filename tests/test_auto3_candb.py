"""CAN database listings: DBC and KCD (auto3_candb). The DBC listing was compared with cantools 40.x (see README)."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto3"


def run(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def kid(t, name: str):
    return next(n for n in t.nodes if n.path.rsplit("/", 1)[-1] == name)


def test_dbc_messages_and_signals(tmp_path):
    t = run(tmp_path, (FIX / "acme.dbc").read_bytes(), "net.dbc")
    info = t.nodes[0].meta["format_info"]
    assert t.nodes[0].fmt == "dbc" and info["dbc_version"] == "ACME-1.4"
    assert info["dbc_nodes"] == ["Gateway", "Engine", "Body"]
    assert info["dbc_messages"] == 3 and info["dbc_signals"] == 8 and info["dbc_extended_ids"] == 1
    msgs = t.blob_path(kid(t, "messages.txt")).read_text().splitlines()
    assert msgs[0] == "0x100\tstd\tEngineStatus\tdlc=8\tsender=Engine"
    assert msgs[1] == "0x500\text\tBodyMux\tdlc=8\tsender=Body"  # 2147484928 = 0x80000500: 29-bit id 0x500
    sigs = t.blob_path(kid(t, "signals.txt")).read_text().splitlines()
    assert sigs[0] == "EngineStatus\tEngineSpeed\t\t0|16\tintel\tunsigned\t(0.25,0)\t[0|16383.75]\trpm\tGateway,Body"
    assert any(s.startswith("BodyMux\tLightState\tm1\t8|8\tmotorola") for s in sigs)
    assert any("\tsigned\t" in s and s.startswith("EngineStatus\tTorque") for s in sigs)


def test_dbc_tolerates_crlf_bom_and_cuts(tmp_path):
    raw = b"\xef\xbb\xbf" + (FIX / "acme.dbc").read_bytes().replace(b"\n", b"\r\n")
    t = run(tmp_path, raw, "net.dbc")
    assert t.nodes[0].meta["format_info"]["dbc_messages"] == 3
    t = run(tmp_path / "t", (FIX / "acme.dbc").read_bytes()[:700], "cut.dbc")  # truncated in the middle of a message
    assert t.nodes[0].fmt == "dbc" and t.nodes[0].meta["format_info"]["dbc_messages"] >= 1


def test_dbc_lookalikes_are_not_matched(tmp_path):
    t = run(tmp_path, b"VERSION \"1\"\nNS_ :\n" + b"just a text file about messages\n" * 50, "a.txt")
    assert t.nodes[0].fmt != "dbc"
    t = run(tmp_path / "b", bytes((i * 31 + 7) & 255 for i in range(5000)), "r.bin")
    assert t.nodes[0].fmt not in ("dbc", "kcd")


def test_kcd_messages_signals_buses(tmp_path):
    t = run(tmp_path, (FIX / "acme.kcd").read_bytes(), "net.kcd")
    info = t.nodes[0].meta["format_info"]
    assert t.nodes[0].fmt == "kcd" and info["kcd_messages"] == 2 and info["kcd_signals"] == 4
    assert info["kcd_buses"] == ["Powertrain 500000"] and info["kcd_nodes"] == ["Gateway", "Engine"]
    msgs = t.blob_path(kid(t, "messages.txt")).read_text().splitlines()
    assert msgs[0] == "0x100\tstandard\tEngineStatus\tlength=8\tproducers=2"
    sigs = t.blob_path(kid(t, "signals.txt")).read_text().splitlines()
    assert sigs[0] == "EngineStatus\tEngineSpeed\t0|16\tlittle\trpm" and sigs[-1] == "Diag\tLevel\t8|8\tbig\t"


def test_kcd_with_entity_declaration_is_refused(tmp_path):
    raw = (FIX / "acme.kcd").read_bytes().replace(
        b"<NetworkDefinition", b'<!DOCTYPE x [<!ENTITY a "b">]>\n<NetworkDefinition', 1)
    t = run(tmp_path, raw, "net.kcd")
    assert "DTD" in t.nodes[0].meta["unextracted"]


def test_ldf_matches_ldfparser(tmp_path):
    """acme.ldf parsed by ldfparser 0.2x gives the same master, slaves, signals, frames and node attributes."""
    t = run(tmp_path, (FIX / "acme.ldf").read_bytes(), "bus.ldf")
    info = t.nodes[0].meta["format_info"]
    assert t.nodes[0].fmt == "ldf" and info["ldf_protocol"] == "2.1" and info["ldf_speed"] == "19.2 kbps"
    assert info["ldf_master"] == "Body" and info["ldf_slaves"] == ["Door", "Mirror"]
    assert info["ldf_signals"] == 3 and info["ldf_frames"] == 2
    assert t.blob_path(kid(t, "signals.txt")).read_text().splitlines()[1] == \
        "DoorTemp\t8 bits\tinit=20\tpublisher=Door\tsubscribers=Body,Mirror"
    assert t.blob_path(kid(t, "frames.txt")).read_text().splitlines() == [
        "DoorStatus\tid=0x10\tpublisher=Door\tlength=2\tDoorOpen@0,DoorTemp@8",
        "MirrorCmd\tid=0x11\tpublisher=Body\tlength=2\tMirrorPos@0"]
    assert t.blob_path(kid(t, "node_attributes.txt")).read_text().splitlines()[0] == \
        "Door\tconfigured_NAD=0x20\tproduct_id=0x0123, 0x4567, 1"


def test_ldf_truncated_and_lookalike(tmp_path):
    raw = (FIX / "acme.ldf").read_bytes()
    t = run(tmp_path / "a", raw[:520], "cut.ldf")  # inside the Frames section
    assert t.nodes[0].fmt == "ldf"
    t = run(tmp_path / "b", b"LIN_description_file;\nsome unrelated text\n" * 3, "x.txt")
    assert t.nodes[0].fmt != "ldf"
