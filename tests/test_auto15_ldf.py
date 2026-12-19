"""LDF sections (auto15_ldf) and optional frame sizes, checked against ldfparser's reading of its own sample files."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto15" / "ldf"
REF = json.loads((FIX / "expected.json").read_text())


def scan(tmp_path: Path, data: bytes, name: str = "acme.ldf"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def listing(t) -> dict[str, list[list[str]]]:
    return {n.path.rsplit("/", 1)[-1]: [ln.split("\t") for ln in t.blob_path(n).read_text().splitlines()]
            for n in t.kids(0) if n.kind == "file"}


@pytest.mark.parametrize("name", sorted(REF))
def test_matches_ldfparser(tmp_path, name):
    r = REF[name]
    t = scan(tmp_path, (FIX / name).read_bytes(), name)
    assert t.nodes[0].fmt == "ldf"
    files = listing(t)
    # signals and unconditional frames
    sigs = {row[0]: row for row in files.get("signals.txt", [])}
    assert set(sigs) == {s[0] for s in r["signals"]}
    for s in r["signals"]:
        assert sigs[s[0]][1] == f"{s[1]} bits" and sigs[s[0]][3] == f"publisher={s[2]}"
    frames = {row[0]: row for row in files.get("frames.txt", [])}
    assert set(frames) == {f[0] for f in r["frames"]}
    for f in r["frames"]:
        row = frames[f[0]]
        assert row[1] == f"id={f[1]:#x}" and row[3].startswith(f"length={f[3]}")
        assert sorted(row[4].split(",")) == sorted(f"{a}@{b}" for a, b in f[4])
    # schedule tables
    got: dict[str, list[tuple[str, float]]] = {}
    for tb, _idx, ent, _args, delay in files.get("schedules.txt", []):
        got.setdefault(tb, []).append((ent, float(delay)))
    assert set(got) == set(r["schedules"])
    for tb, entries in r["schedules"].items():
        assert [d for _, d in got[tb]] == [e[2] for e in entries]
        for (ent, _), e in zip(got[tb], entries):
            if e[1] and not e[0].startswith(("Assign", "Unassign")):
                assert ent == e[1]
    # sporadic, event-triggered, diagnostic
    other = {(row[0], row[1]): row for row in files.get("frames_other.txt", [])}
    assert len(other) == len(r["sporadic"]) + len(r["event"]) + len(r["diag"])
    for k, v in r["sporadic"].items():
        assert other[("sporadic", k)][3] == "frames=" + ",".join(v)
    for k, v in r["event"].items():
        assert other[("event", k)][2] == f"{v[0]:#x}"
        assert other[("event", k)][3] == f"collision_table={v[1] or ''} frames={','.join(v[2])}"
    for k, v in r["diag"].items():
        assert other[("diagnostic", k)][2] == f"{v:#x}"
    # encodings and their signals
    enc = {row[0]: row for row in files.get("encodings.txt", [])}
    assert set(enc) == set(r["encodings"])
    for k, c in r["encodings"].items():
        assert enc[k][1] == " ".join(f"{x}={c[x]}" for x in ("logical", "physical", "bcd", "ascii"))
    rep = {s: k for k, row in enc.items() for s in (row[2].split(",") if len(row) > 2 and row[2] else [])}
    assert rep == r["representation"]


def test_frame_size_follows_id_range_when_omitted(tmp_path):
    t = scan(tmp_path, (FIX / "lin13.ldf").read_bytes())
    rows = {r[0]: r for r in listing(t)["frames.txt"]}
    assert rows["VL1_CPM_Frm2"][1:4] == ["id=0x22", "publisher=CPM", "length=4 (by id range)"]
    assert rows["VL1_CEM_Frm1"][3] == "length=3"   # a stated size wins


def test_hostile_sections_do_not_raise(tmp_path):
    head = b'LIN_description_file;\nLIN_protocol_version = "2.1";\nLIN_language_version = "2.1";\nLIN_speed = 19.2 kbps;\n'
    for i, body in enumerate((b"Schedule_tables {", b"Schedule_tables { A { B delay 1 ms;", b"Schedule_tables { { { } } }",
                 b"Event_triggered_frames { E : ;;; }", b"Signal_encoding_types { X { logical_value, 0, \"a } ",
                 b"Schedule_tables { " + b"A { " * 5000 + b"}" * 5000 + b"}",
                 b"Signal_representation { : ; X : , , ; }")):
        t = scan(tmp_path / str(i), head + b"Nodes { Master: M, 5 ms, 0.1 ms; Slaves: S; }\n" + body + b"\n")
        assert t.nodes[0].fmt in ("ldf", "text", "data")


def test_text_that_is_not_an_ldf_is_not_one(tmp_path):
    t = scan(tmp_path, b"Schedule_tables { A { B delay 1 ms; } }\n" * 10)
    assert t.nodes[0].fmt != "ldf"
