"""DBC listing edge cases (auto3_candb): long-name attributes, databases without messages, Windows-1252, multiplexing, J1939.
Expected values: cantools' reading of the same files (fixtures/auto13/dbc/cantools_readback.json)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto13" / "dbc"
REF = json.loads((FIX / "cantools_readback.json").read_text())


def scan(tmp_path: Path, data: bytes, name: str = "x.dbc"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def rows(t, name):
    node = next((n for n in t.nodes if n.path.endswith("/" + name)), None)
    return [ln.split("\t") for ln in t.blob_path(node).read_text(encoding="utf-8").splitlines()] if node else []


@pytest.mark.parametrize("name", sorted(REF))
def test_listing_equals_cantools(tmp_path, name):
    t = scan(tmp_path, (FIX / name).read_bytes(), name)
    assert t.nodes[0].fmt == "dbc"
    ref = REF[name]
    msgs = sorted((int(m[0], 16), m[1] == "ext", m[2], int(m[3][4:]), m[4][7:]) for m in rows(t, "messages.txt"))
    want = sorted((m["id"], m["ext"], m["name"], m["dlc"], (m["senders"] or ["Vector__XXX"])[0]) for m in ref["messages"])
    assert msgs == want
    sigs = sorted((s[0], s[1], int(s[3].split("|")[0]), int(s[3].split("|")[1]), s[4] == "intel", s[5] == "signed", bool(s[2]),
                   float(s[6][1:-1].split(",")[0]), float(s[6][1:-1].split(",")[1]), s[8]) for s in rows(t, "signals.txt"))
    wsig = sorted((m["name"], s["name"], s["start"], s["len"], s["le"], s["signed"], s["mux"], float(s["scale"]), float(s["offset"]),
                   s["unit"]) for m in ref["messages"] for s in m["signals"])
    assert sigs == wsig


def test_databases_without_messages_are_opened_empty(tmp_path):
    for name in ("empty_ns.dbc", "bus_comment_bare.dbc", "cp1252.dbc"):
        t = scan(tmp_path / name, (FIX / name).read_bytes(), name)
        node = t.nodes[0]
        assert node.fmt == "dbc" and node.meta["format_info"]["opened_empty"] and not rows(t, "messages.txt"), name
    assert scan(tmp_path / "nodes", (FIX / "empty_ns.dbc").read_bytes(), "e.dbc").nodes[0].meta["format_info"]["dbc_messages"] == 0


def test_long_names_replace_the_short_ones(tmp_path):
    t = scan(tmp_path, (FIX / "long_names.dbc").read_bytes(), "l.dbc")
    names = {r[2] for r in rows(t, "messages.txt")}
    assert "M123456789012345678901234567890123" in names  # 34 characters: the file stores a 32-character short name
    assert any(len(r[1]) > 32 for r in rows(t, "signals.txt"))


def test_text_that_only_looks_like_a_dbc_stays_text(tmp_path):
    t = scan(tmp_path, b'VERSION "1"\nsome prose about NS_ and BS_ without the colon\n', "p.dbc")
    assert t.nodes[0].fmt != "dbc"
    t = scan(tmp_path / "b", b'VERSION ""\n\nNS_ :\n\tCM_\n\nBS_:\n\nBU_: A B\n', "ok.dbc")
    assert t.nodes[0].fmt == "dbc" and t.nodes[0].meta["format_info"]["dbc_nodes"] == ["A", "B"]


def test_invalid_utf8_falls_back_to_windows_1252(tmp_path):
    data = (b'VERSION ""\nNS_ :\nBS_:\nBU_: A\nBO_ 5 M: 8 A\n SG_ S : 0|8@1+ (1,0) [0|255] "\xb0C" Vector__XXX\n')
    t = scan(tmp_path, data)
    assert rows(t, "signals.txt")[0][8] == "°C"
