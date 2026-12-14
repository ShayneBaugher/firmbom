"""Code-level matching on a synthetic pack (firmbom.analyze.detectors.code_match).

The pack is invented: projects "Acme Widget" and "Acme Codec", releases 1.0.0 to 1.2.0 of the widget, functions
with made-up constants. Hits are (address, constant) pairs as code_features.extract would give them.
"""

from __future__ import annotations

import json
import lzma

import pytest

from firmbom.analyze.detectors import code_match as cm

FMT = "firmbom-code-pack/1"

# widget_parse changed in 1.2.0; widget_init and widget_close are unchanged in all three releases
PARSE_V1 = [0x11110001, 0x22220002, 0x33330003, 0x44440004, 0x55550005]
PARSE_V2 = [0x11110001, 0x22220002, 0x66660006, 0x77770007, 0x88880008]
INIT = [0x0ABC0001, 0x0ABC0002, 0x0ABC0003, 0x0ABC0004]
CLOSE = [0x0C105E01, 0x0C105E02, 0x0C105E03, 0x0C105E04]
CODEC_RUN = [0x9AB00001, 0x9AB00002, 0x9AB00003, 0x9AB00004]


def _fn(name: str, size: int, values: list[int]) -> dict:
    return {"n": name, "s": size, "v": sorted(values)}


def _widget_release(version: str, parse: list[int]) -> dict:
    return {"version": version, "functions": [_fn("widget_close", 96, CLOSE), _fn("widget_init", 128, INIT),
                                               _fn("widget_parse", 256, parse)]}


def _pack_doc() -> dict:
    return {"format": FMT, "projects": [
        {"name": "Acme Widget", "cpe": "acme:widget", "license": "MIT", "supplier": "Acme",
         "releases": [_widget_release("1.0.0", PARSE_V1), _widget_release("1.1.0", PARSE_V1),
                      _widget_release("1.2.0", PARSE_V2)]},
        {"name": "Acme Codec", "cpe": "acme:codec", "license": "BSD-2-Clause", "supplier": "Acme Labs",
         "releases": [{"version": "3.0", "functions": [_fn("codec_run", 300, CODEC_RUN)]}]},
    ]}


@pytest.fixture()
def pack() -> cm.CodePack:
    return cm.CodePack(_pack_doc(), "synthetic")


def _hits(base: int, values: list[int], spacing: int = 4) -> list[tuple[int, int]]:
    return [(base + i * spacing, v) for i, v in enumerate(values)]


def _file_hits(parse: list[int]) -> list[tuple[int, int]]:
    return _hits(0x1000, parse) + _hits(0x1400, INIT) + _hits(0x1800, CLOSE)


def test_function_constants_close_together_match(pack):
    names = {(m["name"], m["release"]) for m in cm.match_file(pack, _file_hits(PARSE_V1))}
    assert ("widget_parse", 0) in names and ("widget_parse", 1) in names
    assert ("widget_parse", 2) not in names  # 1.2.0 carries other constants
    assert ("widget_init", 0) in names and ("widget_init", 2) in names


def test_constants_scattered_over_a_large_program_do_not_match(pack):
    # the same constants spread 1 MB apart: no window of the function's size holds them
    scattered = [(0x1000 + i * 0x100000, v) for i, v in enumerate(PARSE_V1)]
    assert [m for m in cm.match_file(pack, scattered) if m["name"] == "widget_parse"] == []


def test_one_function_is_not_a_project(pack):
    matches = cm.match_file(pack, _hits(0x2000, CODEC_RUN))
    assert matches and all(m["project"] == 1 for m in matches)
    assert cm.decide(pack, matches) == []  # a single function is below MIN_FUNCTIONS


def test_shared_functions_explain_several_releases_and_give_no_version(pack):
    found = cm.decide(pack, cm.match_file(pack, _file_hits(PARSE_V1)))
    assert len(found) == 1
    f = found[0]
    assert f["names"] == ["widget_close", "widget_init", "widget_parse"]
    assert f["releases"] == ["1.0.0", "1.1.0"]
    cand = cm._candidate(pack, ["/usr/lib/libwidget.a"], "/usr/lib/libwidget.a", f)
    assert cand.version is None
    assert cand.properties["firmbom:version_basis"] == "code-match-several-releases"
    assert cand.properties["firmbom:possible_versions"] == "1.0.0,1.1.0"


def test_vendored_xxhash_functions_are_not_evidence_of_their_host_project():
    # zstd's pack carries its copy of xxHash; libxxhash.so and liblz4.so matched only those functions
    xxh = [[0x5A5A0001 + 16 * k + i for i in range(4)] for k in range(4)]
    names = ["XXH32_endian_align", "XXH64_digest", "ZSTD_XXH64", "XXH3_hashLong"]
    doc = {"format": FMT, "projects": [{"name": "Acme Zip", "cpe": "acme:zip", "license": "BSD", "supplier": "Acme",
                                        "releases": [{"version": "1.0", "functions": [
                                            _fn(n, 128, v) for n, v in zip(names, xxh)]}]}]}
    p = cm.CodePack(doc, "vendored")
    hits = [h for k, v in enumerate(xxh) for h in _hits(0x1000 + 0x400 * k, v)]
    assert len(cm.match_file(p, hits)) == 4
    assert cm.decide(p, cm.match_file(p, hits)) == []


def test_a_changed_function_narrows_to_one_release(pack):
    found = cm.decide(pack, cm.match_file(pack, _file_hits(PARSE_V2)))
    assert len(found) == 1
    assert found[0]["releases"] == ["1.2.0"]
    cand = cm._candidate(pack, ["/usr/lib/libwidget.a"], "/usr/lib/libwidget.a", found[0])
    assert cand.version == "1.2.0"
    assert cand.properties["firmbom:version_basis"] == "code-match-single-release"
    assert cand.evidence[0].method == "binary:code:Acme Widget"
    assert cand.properties["firmbom:code_match"] == "true"
    assert cand.group_key == "fp:Acme Widget"


def test_partial_explanation_gives_no_version(pack):
    # widget_parse of 1.2.0 with widget_init and widget_close of the older releases: no release explains all
    hits = _hits(0x1000, PARSE_V2) + _hits(0x1400, INIT) + _hits(0x1800, CLOSE)
    doc = _pack_doc()
    fns = doc["projects"][0]["releases"][2]["functions"]  # sorted: widget_close, widget_init, widget_parse
    assert [f["n"] for f in fns] == ["widget_close", "widget_init", "widget_parse"]
    fns[0] = _fn("widget_close", 96, [0x0C10F001, 0x0C10F002, 0x0C10F003, 0x0C10F004])
    fns[1] = _fn("widget_init", 128, [0x0ABC0009, 0x0ABC000A, 0x0ABC000B, 0x0ABC000C])
    p2 = cm.CodePack(doc, "partial")
    found = cm.decide(p2, cm.match_file(p2, hits))
    assert len(found) == 1
    cand = cm._candidate(p2, ["/x"], "/x", found[0])
    assert cand.version is None
    assert cand.properties["firmbom:version_basis"] == "code-match-partial"


def test_candidate_quotes_named_functions(pack):
    found = cm.decide(pack, cm.match_file(pack, _file_hits(PARSE_V1)))
    cand = cm._candidate(pack, ["/x"], "/x", found[0])
    quotes = [e.quote for e in cand.evidence]
    assert 1 <= len(quotes) <= cm.MAX_QUOTES
    assert all(q in found[0]["names"] for q in quotes)


def test_packs_for_honours_the_disable_switch(monkeypatch):
    monkeypatch.setenv(cm.PACK_ENV, "")

    class _Facts:
        code_packs: list = []

    assert cm.packs_for(_Facts()) == []


def test_extra_pack_is_loaded_from_the_scan_option(monkeypatch, tmp_path):
    monkeypatch.delenv(cm.PACK_ENV, raising=False)
    path = tmp_path / "acme-code-pack.json.xz"
    path.write_bytes(lzma.compress(json.dumps(_pack_doc()).encode("utf-8")))

    class _Facts:
        code_packs = [path]

    assert any(p.source.endswith("acme-code-pack.json.xz") for p in cm.packs_for(_Facts()))


def test_wrong_format_is_refused(tmp_path):
    path = tmp_path / "bad.json.xz"
    path.write_bytes(lzma.compress(json.dumps({"format": "other/1", "projects": []}).encode("utf-8")))
    with pytest.raises(ValueError):
        cm._load_file(str(path))
