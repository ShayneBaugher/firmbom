"""ASAM FIBEX (auto12_fibex). Expected frames come from canmatrix's reading of the source DBC files (fixtures README)."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto12" / "fibex"
REF = json.loads((FIX / "ref.json").read_text())


def run(tmp_path: Path, data: bytes, name: str = "x.xml"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def member(t, name: str) -> str:
    return t.blob_path(next(n for n in t.nodes if n.path.endswith("/" + name))).read_text()


def test_frames_match_canmatrix(tmp_path):
    for fn, frames in REF.items():
        t = run(tmp_path / fn, (FIX / fn).read_bytes(), fn)
        assert t.nodes[0].fmt == "fibex", fn
        ours = {}
        for ln in member(t, "frames.txt").splitlines():
            _id, name, blen, _typ, ident, sigs = ln.split("\t")
            ours[name] = (ident, int(blen), sorted(s for s in sigs.split(",") if s))
        assert set(ours) == {f[0] for f in frames}, fn
        for name, cid, size, ext, sigs in frames:
            ident, blen, snames = ours[name]
            assert (str(cid) == ident or (ext and str(cid) in ident)) and blen == size and snames == sorted(sigs), (fn, name)


def test_dlt_non_verbose_example(tmp_path):
    t = run(tmp_path, (FIX / "dlt_nonverbose.xml").read_bytes())
    info = t.nodes[0].meta["format_info"]
    assert t.nodes[0].fmt == "fibex" and info["fibex_version"] == "3.1.0" and info["fibex_project"] == "projectTCB"
    assert (info["fibex_ecus"], info["fibex_pdus"], info["fibex_signals"], info["fibex_frames"]) == (1, 12, 14, 5)
    ctxs = member(t, "dlt_contexts.txt").splitlines()
    assert ctxs[0].split("\t")[:3] == ["TCB", "APP1", "CON1"] and len(ctxs) == 3
    assert "TCB\tTCB\t\t001.004.062" in member(t, "ecus.txt")
    assert "Buffer near limit. Free size:" in member(t, "pdus.txt")


def test_empty_doctype_and_garbage(tmp_path):
    raw = b'<?xml version="1.0"?><fx:FIBEX xmlns:fx="http://www.asam.net/xml/fbx"><fx:ELEMENTS/></fx:FIBEX>'
    t = run(tmp_path / "a", raw)
    assert t.nodes[0].fmt == "fibex" and t.nodes[0].meta["format_info"]["opened_empty"]
    t = run(tmp_path / "b", b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]>' + raw[raw.index(b"<fx:"):])
    assert "DTD" in t.nodes[0].meta["unextracted"] and len(t.nodes) == 1
    t = run(tmp_path / "c", raw[:60])
    assert t.nodes[0].fmt != "fibex"
    t = run(tmp_path / "d", b"<?xml version='1.0'?><root><a/></root>")
    assert t.nodes[0].fmt != "fibex"
