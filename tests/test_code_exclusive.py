"""Sibling exclusivity, confidence and the no-code-pack switch (firmbom.analyze.detectors.code_match).

Synthetic packs with invented "Acme" projects. Two projects share one function's constants (the same function in
both), and each has its own functions. Hits are (address, constant) pairs as code_features.extract would give them.
"""

from __future__ import annotations

import pytest

from firmbom.analyze.detectors import code_match as cm

FMT = "firmbom-code-pack/1"

PARSE = [0x11110001, 0x22220002, 0x33330003, 0x44440004, 0x55550005]  # Acme Widget's parse; Acme Codec's hash too
INIT = [0x0ABC0001, 0x0ABC0002, 0x0ABC0003, 0x0ABC0004]
CLOSE = [0x0C105E01, 0x0C105E02, 0x0C105E03, 0x0C105E04]
FLUSH = [0x0F100001, 0x0F100002, 0x0F100003, 0x0F100004]
CODEC_RUN = [0x9AB00001, 0x9AB00002, 0x9AB00003, 0x9AB00004]


def _fn(name, size, values):
    return {"n": name, "s": size, "v": sorted(values)}


def _pack(widget_functions: list[dict]) -> cm.CodePack:
    return cm.CodePack({"format": FMT, "projects": [
        {"name": "Acme Widget", "cpe": "acme:widget", "license": "MIT", "supplier": "Acme",
         "releases": [{"version": "1.0.0", "functions": widget_functions}]},
        {"name": "Acme Codec", "cpe": "acme:codec", "license": "BSD-2-Clause", "supplier": "Acme Labs",
         "releases": [{"version": "3.0", "functions": [_fn("codec_hash", 128, PARSE),
                                                       _fn("codec_run", 300, CODEC_RUN)]}]},
    ]}, "synthetic")


def _widget(*extra: dict) -> list[dict]:
    return [_fn("widget_close", 96, CLOSE), _fn("widget_init", 128, INIT), _fn("widget_parse", 256, PARSE),
            *extra]


def _hits(base: int, values: list[int]) -> list[tuple[int, int]]:
    return [(base + 4 * i, v) for i, v in enumerate(values)]


def _decide_exclusive(pack: cm.CodePack, hits: list[tuple[int, int]]) -> list[dict]:
    ms = cm.match_file(pack, hits)
    for m in ms:
        m["pk"] = (0, m["project"])
    return cm.decide(pack, cm.exclusive(ms))


def test_code_shared_by_two_projects_is_evidence_for_neither():
    pack = _pack(_widget())
    # the parse function is in both projects at the same address range with the same weight: shared
    assert _decide_exclusive(pack, _hits(0x1000, PARSE)) == []


def test_remaining_names_must_still_reach_min_functions():
    pack = _pack(_widget())
    # init and close are exclusive to Acme Widget (two names); parse is shared: below MIN_FUNCTIONS
    hits = _hits(0x1000, PARSE) + _hits(0x1400, INIT) + _hits(0x1800, CLOSE)
    assert _decide_exclusive(pack, hits) == []


def test_project_with_exclusive_functions_is_reported_without_the_shared_one():
    pack = _pack(_widget(_fn("widget_flush", 64, FLUSH)))
    hits = _hits(0x1000, PARSE) + _hits(0x1400, INIT) + _hits(0x1800, CLOSE) + _hits(0x1C00, FLUSH)
    found = _decide_exclusive(pack, hits)
    assert len(found) == 1
    assert pack.projects[found[0]["project"]]["name"] == "Acme Widget"
    assert found[0]["names"] == ["widget_close", "widget_flush", "widget_init"]  # parse is not counted
    assert "widget_parse" not in found[0]["names"]


def test_codec_with_only_a_shared_function_is_not_reported():
    pack = _pack(_widget())
    # Acme Codec's hash is the widget's parse: shared; its codec_run is absent
    found = _decide_exclusive(pack, _hits(0x2000, PARSE))
    assert [pack.projects[f["project"]]["name"] for f in found] == []


def test_exclusive_drops_only_the_overlapping_shared_variant():
    pack = _pack(_widget())
    ms = cm.match_file(pack, _hits(0x1000, PARSE) + _hits(0x9000, CODEC_RUN))
    for m in ms:
        m["pk"] = (0, m["project"])
    kept = cm.exclusive(ms)
    names = sorted((pack.projects[m["project"]]["name"], m["name"]) for m in kept)
    # the parse window is shared by Widget and Codec (both dropped); codec_run is exclusive to Codec
    assert names == [("Acme Codec", "codec_run")]


def test_a_lead_below_six_exclusive_functions_and_a_formula_from_six():
    pack = _pack(_widget())
    base = {"project": 0, "releases": ["1.0.0"], "full": True, "covered": 3, "weight": 9.0,
            "quotes": ["widget_close"]}
    three = dict(base, names=["widget_close", "widget_init", "widget_parse"])
    assert cm._candidate(pack, ["/x"], "/x", three).evidence[0].confidence == 0.5
    six = dict(base, names=[f"widget_fn{i}" for i in range(6)], covered=6)
    assert cm._candidate(pack, ["/x"], "/x", six).evidence[0].confidence == pytest.approx(0.64)
    ten = dict(base, names=[f"widget_fn{i}" for i in range(10)], covered=10)
    assert cm._candidate(pack, ["/x"], "/x", ten).evidence[0].confidence == pytest.approx(0.8)
    many = dict(base, names=[f"widget_fn{i}" for i in range(20)], covered=20)
    assert cm._candidate(pack, ["/x"], "/x", many).evidence[0].confidence == pytest.approx(0.8)


class _Facts:
    def __init__(self, code_packs=(), no_code_pack=False):
        self.code_packs = list(code_packs)
        self.no_code_pack = no_code_pack


def test_no_code_pack_switch_drops_the_bundled_pack(monkeypatch):
    monkeypatch.delenv(cm.PACK_ENV, raising=False)
    assert cm.packs_for(_Facts(no_code_pack=True)) == []


def test_blank_environment_value_drops_the_bundled_pack(monkeypatch):
    monkeypatch.setenv(cm.PACK_ENV, " ")  # a single space: the only way to set it blank from PowerShell
    assert cm.packs_for(_Facts()) == []

def test_cli_flag_is_declared_and_reaches_scan():
    import inspect
    from firmbom import scan as scan_mod
    from firmbom.analyze.facts import FactCache

    assert "no_code_pack" in inspect.signature(scan_mod.scan).parameters
    assert FactCache.__init__ is not None
    import subprocess, sys
    out = subprocess.run([sys.executable, "-c", "from firmbom.cli import main; raise SystemExit(main())",
                          "scan", "--help"], capture_output=True, text=True)
    assert "--no-code-pack" in out.stdout