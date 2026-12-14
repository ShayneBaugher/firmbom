"""tools/kb_yara_rules.py build: rules from per-project data strings (invented projects)."""

from __future__ import annotations

import json
import lzma
import sqlite3
import sys
from pathlib import Path

import pytest

from firmbom.analyze.rules import index as S
from firmbom.analyze.rules import yara as yr

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import kb_yara_rules as gen  # noqa: E402

pytestmark = pytest.mark.skipif(not yr.available(), reason="yara-python not installed")

SHARED = ["out of memory error", "invalid argument given"]


def _raw(work: Path, name: str, releases: list[tuple[str, list[str]]]) -> None:
    (work / "raw").mkdir(parents=True, exist_ok=True)
    with lzma.open(work / "raw" / f"{name}.json.xz", "wt", encoding="utf-8") as f:
        json.dump({"project": name, "releases": [{"version": v, "strings": s} for v, s in releases]}, f)


def _pack(path: Path) -> Path:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE projects(id INTEGER PRIMARY KEY, name TEXT NOT NULL, cpe TEXT, license TEXT, "
                "supplier TEXT, core_weight REAL NOT NULL, max_weight REAL NOT NULL, family TEXT, complete INTEGER)")
    con.execute("INSERT INTO projects VALUES (1, 'acmecodec', 'cpe:2.3:a:acme:acmecodec', 'MIT', NULL, 1, 1, NULL, 0)")
    con.commit()
    con.close()
    return path


def test_rules_use_unique_strings_find_their_version_and_skip_thin_projects(tmp_path):
    own = [f"frame error number {i:02d} occurred" for i in range(8)]
    named = ["acmecodec: cannot open stream"]
    _raw(tmp_path, "acmecodec", [(v, own + named + SHARED + [f"AcmeCodec library v{v} ready"])
                                 for v in ("2.0.1", "2.1.0", "2.2.3")])
    _raw(tmp_path, "zenithzip", [("1.0", SHARED + ["zenithzip block too short"])])  # too few unique strings
    _raw(tmp_path, "otherlib", [("3.1", SHARED + ["otherlib: init failed"]
                                 + [f"unique message {i:02d} printed here" for i in range(7)])])
    # vendored code: strings unique among the projects, none carrying the project's name -> no rule
    _raw(tmp_path, "duoclient", [("1.4", SHARED + [f"the on_callback_{i:02d} failed" for i in range(8)])])
    out = tmp_path / "kb.yar"
    assert gen.build(tmp_path / "s.json", tmp_path, _pack(tmp_path / "fp.fp"), out) == 0
    report = json.loads(out.with_suffix(".report.json").read_text())
    assert report["few_strings"] == ["zenithzip"] and report["rules"] == 2
    assert report["no_name_anchor"] == ["duoclient"]
    text = out.read_text()
    assert "out of memory error" not in text  # shared by several projects: never a rule string
    rs = yr.compile_files([out], S.load_database(None, "").signatures)
    acme = next(ri for ri in rs.info.values() if ri.sig == "kb:acmecodec")
    assert acme.entry["cpe"] == "cpe:2.3:a:acme:acmecodec"
    blob = b"\x00".join(s.encode() for s in own[:5] + named + ["AcmeCodec library v2.3.0 ready"]) + b"\x00"
    got = [(sid, v) for sid, v, _o, _t in rs.match_data(blob)]
    assert ("kb:acmecodec", "2.3.0") in got
    # two of its strings are not enough (its condition needs more), nor many without a name anchor
    assert not rs.match_data(b"\x00".join(s.encode() for s in own[:2] + named))
    assert not rs.match_data(b"\x00".join(s.encode() for s in own))


def test_bundled_copy_keeps_the_rule_and_is_reported(tmp_path):
    xml = [f"xml token mismatch kind {i:02d}" for i in range(8)] + ["acmexml: parser not ready"]
    _raw(tmp_path, "acmexml", [(v, xml + SHARED) for v in ("2.4.0", "2.5.0")])
    _raw(tmp_path, "acmepy", [("3.11", xml + SHARED + [f"acmepy interpreter fault {i:02d}" for i in range(7)])])
    _raw(tmp_path, "zenithzip", [("1.0", SHARED)])
    _raw(tmp_path, "otherlib", [("3.1", SHARED)])
    out = tmp_path / "kb.yar"
    assert gen.build(tmp_path / "s.json", tmp_path, _pack(tmp_path / "fp.fp"), out) == 0
    report = json.loads(out.with_suffix(".report.json").read_text())
    assert report["bundled_in"] == {"acmexml": ["acmepy"]}
    assert "rule kb_acmexml" in out.read_text()


def test_a_project_no_string_names_needs_many_unique_strings(tmp_path):
    many = [f"block checksum mismatch number {i:02d}" for i in range(14)]
    _raw(tmp_path, "zenithcore", [(v, many + SHARED) for v in ("1.0", "1.1")])
    _raw(tmp_path, "otherlib", [("3.1", SHARED + ["otherlib: init failed"] + [f"unique message {i:02d} printed here"
                                                                              for i in range(7)])])
    _raw(tmp_path, "zenithzip", [("1.0", SHARED)])
    out = tmp_path / "kb.yar"
    assert gen.build(tmp_path / "s.json", tmp_path, _pack(tmp_path / "fp.fp"), out) == 0
    report = json.loads(out.with_suffix(".report.json").read_text())
    assert report["nameless"] == ["zenithcore"]
    rs = yr.compile_files([out], S.load_database(None, "").signatures)
    hit = lambda strs: [sid for sid, *_ in rs.match_data(b"\x00".join(s.encode() for s in strs))]  # noqa: E731
    assert "kb:zenithcore" in hit(many[:7])  # half of them
    assert "kb:zenithcore" not in hit(many[:5])


def test_work_directories_merge_by_project_and_release(tmp_path):
    a, b = tmp_path / "libs", tmp_path / "progs"
    _raw(a, "acmecodec", [("2.0", ["lib string one here"])])
    _raw(b, "acmecodec", [("2.0", ["prog string two here"]), ("2.1", ["prog string three"])])
    got = gen.load_raws([a, b])
    assert got == {"acmecodec": [{"version": "2.0", "strings": ["lib string one here", "prog string two here"]},
                                 {"version": "2.1", "strings": ["prog string three"]}]}


def test_libraries_and_programs_get_one_rule_each_under_one_identity(tmp_path):
    libs, progs = tmp_path / "libs", tmp_path / "progs"
    lib = [f"frame error number {i:02d} occurred" for i in range(8)] + ["acmecodec: cannot open stream"]
    prog = [f"usage line {i:02d} of the tool" for i in range(8)] + ["acmecodec-tool: bad option"]
    _raw(libs, "acmecodec", [(v, lib + SHARED) for v in ("2.0", "2.1")])
    _raw(progs, "acmecodec", [(v, prog + SHARED) for v in ("2.4", "2.5")])
    for w in (libs, progs):
        _raw(w, "zenithzip", [("1.0", SHARED)])
        _raw(w, "otherlib", [("3.1", SHARED)])
    out = tmp_path / "kb.yar"
    assert gen.build(tmp_path / "s.json", [libs], _pack(tmp_path / "fp.fp"), out, program_work=[progs]) == 0
    text = out.read_text()
    assert "rule kb_acmecodec {" in text and "rule kb_acmecodec_bin2 {" in text
    rs = yr.compile_files([out], S.load_database(None, "").signatures)
    assert sorted(ri.identifier for ri in rs.info.values() if ri.sig == "kb:acmecodec") == [
        "kb_acmecodec", "kb_acmecodec_bin2"]
    blob = b"\x00".join(s.encode() for s in prog[:5] + prog[-1:])
    assert [sid for sid, *_ in rs.match_data(blob)] == ["kb:acmecodec"]


def test_a_static_program_holding_a_library_keeps_the_library_rule(tmp_path):
    libs, progs = tmp_path / "libs", tmp_path / "progs"
    zlibish = [f"stream block error kind {i:02d}" for i in range(14)]  # names nothing: a nameless rule
    _raw(libs, "zenithcore", [(v, zlibish + SHARED) for v in ("1.0", "1.1")])
    _raw(libs, "otherlib", [("3.1", SHARED)])
    _raw(libs, "zenithzip", [("1.0", SHARED)])
    box = [f"applet number {i:02d} failed to start" for i in range(8)] + ["acmebox: unknown applet"]
    _raw(progs, "acmebox", [("1.36", box + zlibish + SHARED)])  # links zenithcore statically
    out = tmp_path / "kb.yar"
    assert gen.build(tmp_path / "s.json", [libs], _pack(tmp_path / "fp.fp"), out, program_work=[progs]) == 0
    report = json.loads(out.with_suffix(".report.json").read_text())
    assert "zenithcore" in report["nameless"] and report["bundled_in"]["zenithcore"] == ["acmebox"]
    text = out.read_text()
    assert "rule kb_acmebox" in text
    # the program's rule takes none of the library's strings
    assert not any(s in text.split("rule kb_acmebox", 1)[1].split("}", 1)[0] for s in zlibish)


def test_bare_identifiers_are_not_rule_strings():
    # a library's function names (from __func__) are the import names of every program that links it
    assert not gen._usable("acmecodec_open_stream")
    assert gen._usable("ACMECODEC_DEBUG_LEVEL")  # environment variable name: not an import
    assert gen._usable("acmecodec_open_stream: bad header")


def test_signature_index_resolves_aliases_and_names():
    idx = gen.signature_index(S.load_database(None, ""))
    from firmbom.compose.compose import _base
    # "procps" names procps_legacy and, through the alias table, procps-ng: ambiguous, so no rule of its own
    assert idx[_base("procps")] == gen.AMBIGUOUS
    assert idx[_base("procps-ng")] == "procps_ng"
    assert idx[_base("libexpat")] == idx[_base("expat")] != gen.AMBIGUOUS


def test_name_tokens():
    assert gen.name_tokens("duo_unix") == {"duo_unix", "duo-unix", "duo unix"}
    assert "png" not in gen.name_tokens("libpng") and "libpng" in gen.name_tokens("libpng")
    assert "expat" in gen.name_tokens("libexpat")
    assert gen.package_tokens(["libbluetooth3", "libbluetooth-dev", "libduo3t64", "libapr1"]) == {
        "libbluetooth", "bluetooth", "libduo", "libapr"}
