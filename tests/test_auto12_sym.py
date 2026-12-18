"""PEAK Symbol files (auto12_sym). Expected messages come from cantools 41+ loading the same public test files
(fixtures/auto12/sym/symref.json, written by symref.py in WSL; see the fixtures README)."""

from __future__ import annotations

import json
import random
import re
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto12" / "sym"
REF = json.loads((FIX / "symref.json").read_text())


def run(tmp_path: Path, data: bytes, name: str = "x.sym"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def member(t, name: str):
    return t.blob_path(next(n for n in t.nodes if n.path.endswith("/" + name))).read_text()


def test_messages_match_cantools(tmp_path):
    for fn in sorted(p.name for p in FIX.glob("*.sym")):
        ref = REF[fn]
        if "error" in ref:
            continue
        t = run(tmp_path / fn, (FIX / fn).read_bytes(), fn)
        assert t.nodes[0].fmt == "peak-sym", fn
        seen: dict[str, tuple[int, int, int | None]] = {}
        for ln in member(t, "messages.txt").splitlines()[1:]:
            _sec, name, mid, _typ, length, _cyc, _mux = ln.split("\t")
            if mid:
                ids = [int(x, 16) for x in re.findall(r"([0-9A-Fa-f]+)h?", mid)]
                seen.setdefault(name, (ids[0], ids[-1], int(length) if length else None))
        want = {m[0]: (m[1], m[2]) for m in ref["messages"]}
        assert set(seen) == set(want), fn
        for name, (lo, hi, ln_) in seen.items():
            assert lo <= want[name][0] <= hi, (fn, name)
            if ln_ is not None:
                assert ln_ == want[name][1], (fn, name)


def test_signals_enums_and_version(tmp_path):
    t = run(tmp_path, (FIX / "jopp-6.0.sym").read_bytes())
    info = t.nodes[0].meta["format_info"]
    assert info["sym_format_version"] == "6.0" and info["sym_title"] == "Jopp" and info["sym_enums"] == 1
    assert info["sym_messages"] == 6 and info["sym_message_blocks"] == 8
    sigs = member(t, "signals.txt")
    assert "Message1\tSignal2 32" in sigs and "Symbol3\tSignal2 6" in sigs
    t = run(tmp_path / "v5", (FIX / "jopp-5.0.sym").read_bytes())
    assert t.nodes[0].meta["format_info"]["sym_format_version"] == "5.0"
    assert "Message1\tSignal1 unsigned 0,11" in member(t, "signals.txt")


def test_special_names_multiline_enum_and_empty(tmp_path):
    t = run(tmp_path / "a", (FIX / "special-chars-6.0.sym").read_bytes())
    assert member(t, "messages.txt").splitlines()[1].split("\t")[1] == "A/=*"
    t = run(tmp_path / "b", (FIX / "test_multiline_enum.sym").read_bytes())
    assert t.nodes[0].meta["format_info"]["sym_enums"] >= 1
    t = run(tmp_path / "c", (FIX / "empty-6.0.sym").read_bytes())
    assert t.nodes[0].fmt == "peak-sym" and t.nodes[0].meta["format_info"]["opened_empty"]


def test_lookalikes_and_damage(tmp_path):
    t = run(tmp_path / "a", b"FormatVersion=7.0\n[X]\nID=1h\n")
    assert t.nodes[0].fmt != "peak-sym"
    rnd = random.Random(3)
    t = run(tmp_path / "b", b"FormatVersion=6.0\n" + bytes(rnd.randrange(256) for _ in range(4000)))
    assert t.nodes[0].fmt != "peak-sym" or t.nodes[0].meta.get("warnings") is not None
    raw = (FIX / "jopp-6.0.sym").read_bytes()
    t = run(tmp_path / "c", raw[:len(raw) // 2])
    assert t.nodes[0].fmt == "peak-sym"
