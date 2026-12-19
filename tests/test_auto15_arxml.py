"""CAN matrix of ARXML system descriptions (auto15_arxml), checked against cantools' reading of its own sample files."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto15" / "arxml"
REF = json.loads((FIX / "expected.json").read_text())
# cantools derives these from the secure-communication properties of a secured PDU; firmbom lists the payload only
EXTRA_IN_REF = {("system-4.2.arxml", "Message3"): {"Message3_Authenticator", "Message3_Freshness"}}


def scan(tmp_path: Path, data: bytes, name: str = "acme.arxml"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def listing(t) -> dict[str, list[list[str]]]:
    return {n.path.rsplit("/", 1)[-1]: [ln.split("\t") for ln in t.blob_path(n).read_text().splitlines()]
            for n in t.kids(0) if n.kind == "file"}


@pytest.mark.parametrize("name", sorted(REF))
def test_matches_cantools(tmp_path, name):
    t = scan(tmp_path, (FIX / name).read_bytes(), name)
    assert t.nodes[0].fmt == "arxml"
    files = listing(t)
    frames = {r[1]: r for r in files["can_frames.txt"]}
    sigs: dict[str, dict[str, list[str]]] = {}
    for r in files.get("can_signals.txt", []):
        sigs.setdefault(r[0], {})[r[1]] = r
    exp = {m[0]: m for m in REF[name]["messages"]}
    assert set(frames) == set(exp)
    for fname, m in exp.items():
        row = frames[fname]
        assert row[2] == f"{m[1]:#x}" and row[3] == ("extended" if m[2] else "standard") and row[4] == str(m[3])
        want = {s[0]: s for s in m[5] if s[0] not in EXTRA_IN_REF.get((name, fname), set())}
        got = sigs.get(fname, {})
        assert set(got) == set(want), fname
        for sn, s in want.items():
            assert got[sn][2:5] == [str(s[1]), str(s[2]), s[3]], (fname, sn)
        assert int(row[6]) == len(got)


def test_octal_lengths_and_system_signal_column(tmp_path):
    t = scan(tmp_path, (FIX / "system-4.2.arxml").read_bytes())
    sig = {(r[0], r[1]): r for r in listing(t)["can_signals.txt"]}
    assert sig[("Message4", "signal2_1c")][3] == "11"       # `<LENGTH>013</LENGTH>`: AUTOSAR integers are octal
    assert sig[("Message4", "signal2_1c")][5] == "Signal2_1C"  # the system signal behind the I-SIGNAL
    assert t.nodes[0].meta["format_info"]["arxml_can_frames"] == 8


def test_multiplexed_pdu_lists_selector_once(tmp_path):
    t = scan(tmp_path, (FIX / "system-3.2.3.arxml").read_bytes())
    names = [r[1] for r in listing(t)["can_signals.txt"] if r[0] == "Multiplexed"]
    assert names.count("Multiplexed_selector1") == 1 and "Static" in names and "World1" in names


def test_hostile_documents_do_not_raise(tmp_path):
    good = (FIX / "system-4.2.arxml").read_bytes()
    cases = [good[:len(good) // 2], good.replace(b"</AUTOSAR>", b""),
             good.replace(b"MOST-SIGNIFICANT-BYTE-FIRST", b"?"),
             good.replace(b"<LENGTH>11</LENGTH>", b"<LENGTH>99999999999999999999</LENGTH>"),
             good.replace(b"<FRAME-REF", b"<FRAME-REF-X"),
             b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]>' + good.split(b"?>", 1)[1]]
    for i, data in enumerate(cases):
        t = scan(tmp_path / str(i), data)
        assert t.nodes[0].fmt in ("arxml", "text", "xml", "data")


def test_deep_nesting_is_refused_not_slow(tmp_path):
    good = (FIX / "system-4.2.arxml").read_bytes()
    deep = b"<AR-PACKAGES>" * 3000 + b"</AR-PACKAGES>" * 3000
    t = scan(tmp_path, good.replace(b"</AUTOSAR>", deep + b"</AUTOSAR>"))
    assert t.nodes[0].fmt in ("arxml", "text", "xml", "data")
