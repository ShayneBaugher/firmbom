"""YARA rules as a signature source (analyze/yara_rules.py). Invented projects ("AcmeZip", "Zenith RTOS")."""

from __future__ import annotations

from pathlib import Path

import pytest

from firmbom.analyze import signatures as S
from firmbom.analyze import yara_rules as yr
from firmbom.analyze.detectors import signature_scan as SS

from test_signatures import FakeFacts, FakeView, _node, _write

pytestmark = pytest.mark.skipif(not yr.available(), reason="yara-python not installed")

RULES = r'''
rule acmezip {
  meta:
    name = "acmezip"
    license = "Zlib"
    origin = "open-source"
    cpe = "cpe:2.3:a:acme:acmezip"
    version = "AcmeZip v?(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $banner = /AcmeZip v?[0-9]+\.[0-9]+\.[0-9]+/
    $table = "acmezip_inflate_fast"
  condition:
    $banner and $table
}

rule zenith_rtos {
  meta:
    name = "zenith-rtos"
    origin = "proprietary"
    requires_version = "true"
    version = "Zenith RTOS (\\d+\\.\\d+)"
  strings:
    $a = "Zenith RTOS"
  condition:
    $a
}
'''


@pytest.fixture
def rules(tmp_path, monkeypatch):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "acme.yar").write_text(RULES, encoding="utf-8")
    monkeypatch.setenv(yr.ENV, str(d))
    S.load_database.cache_clear()
    yield d
    S.load_database.cache_clear()


def _detect(tmp_path, blob: bytes, path: str = "fw/usr/lib/libacmezip.so.3") -> dict:
    nodes = [_node(1, path, "sha-a")]
    view = FakeView(nodes, {"sha-a": _write(tmp_path, "a.bin", blob)})
    return {c.name: c for c in SS.detect_signatures(view, FakeFacts(view))}


def test_a_rule_names_its_component_with_the_release_it_states(rules, tmp_path):
    db = S.get_database()
    assert "yara:acmezip" in db.signatures and db.signatures["yara:acmezip"].cpe == "cpe:2.3:a:acme:acmezip"
    blob = b"\x7fELF" + b"\x00" * 60 + b"\x00AcmeZip v3.1.4 (c) Acme\x00acmezip_inflate_fast\x00" + b"\x00" * 32
    got = _detect(tmp_path, blob)
    assert got["acmezip"].version == "3.1.4"


def test_the_rule_condition_decides(rules, tmp_path):
    # the banner alone (no inflate table): the condition does not hold, nothing is named
    blob = b"\x7fELF" + b"\x00" * 60 + b"\x00AcmeZip v3.1.4 (c) Acme\x00" + b"\x00" * 32
    assert "acmezip" not in _detect(tmp_path, blob)


def test_requires_version_reports_nothing_without_a_release(rules):
    db = S.get_database()
    assert db.yara_hits(b"\x00Zenith RTOS kernel\x00") == []
    assert [(h.sig, h.version) for h in db.yara_hits(b"\x00Zenith RTOS 4.2 ready\x00")] == [("yara:zenith_rtos", "4.2")]


def _bundled_rule_ids() -> set[str]:
    """Signature ids the bundled rule files define themselves (rules that name a component of their own)."""
    S.load_database.cache_clear()
    try:
        return {s for s in S.get_database().signatures if s.startswith("yara:")}
    finally:
        S.load_database.cache_clear()


def test_extends_feeds_an_existing_signature(tmp_path, monkeypatch):
    base = _bundled_rule_ids()
    d = tmp_path / "r"
    d.mkdir()
    (d / "ext.yar").write_text('rule more_zlib { meta: extends = "zlib" version = "acme-zlib-(\\\\d+\\\\.\\\\d+\\\\.\\\\d+)" '
                               'strings: $a = "acme-zlib-" condition: $a }', encoding="utf-8")
    monkeypatch.setenv(yr.ENV, str(d))
    S.load_database.cache_clear()
    try:
        db = S.get_database()
        assert [(h.sig, h.version) for h in db.yara_hits(b"\x00acme-zlib-1.2.13\x00")] == [("zlib", "1.2.13")]
        assert {s for s in db.signatures if s.startswith("yara:")} == base  # the rule added no signature
    finally:
        S.load_database.cache_clear()


def test_bad_rules_are_problems_not_crashes(tmp_path, monkeypatch):
    d = tmp_path / "bad"
    d.mkdir()
    (d / "bad.yar").write_text("rule broken { strings: $a = \"x\" condition: $b }", encoding="utf-8")
    monkeypatch.setenv(yr.ENV, str(d))
    S.load_database.cache_clear()
    try:
        db = S.get_database()
        assert any("bad.yar: YARA rules do not compile" in str(p.get("error")) for p in db.problems)
        # the broken file is left out; the other rule files (bundled) still run
        assert db.yara is None or "bad.yar" not in db.yara.files
    finally:
        S.load_database.cache_clear()


def test_a_bad_rule_is_left_out_and_the_rest_of_its_file_runs(tmp_path):
    f = tmp_path / "mixed.yar"
    f.write_text('rule bad { meta: extends = "no-such-signature" strings: $a = "zzzz_bad_marker" condition: $a }\n'
                 'rule good { meta: name = "acmegood" strings: $a = "acmegood engine ready" condition: $a }\n',
                 encoding="utf-8")
    problems: list = []
    rs = yr.compile_files([f], S.load_database(None, "").signatures, problems)
    assert [p["error"] for p in problems] == ["mixed.yar: rule bad: extends unknown signature 'no-such-signature'"]
    assert [sid for sid, *_ in rs.match_data(b"\x00acmegood engine ready\x00zzzz_bad_marker\x00")] == ["yara:good"]
    with pytest.raises(yr.RuleError):  # firmbom yara check stays strict
        yr.compile_files([f], S.load_database(None, "").signatures)


def test_a_later_file_redefining_an_id_replaces_the_earlier_rule(tmp_path):
    old, new = tmp_path / "a_bundled.yar", tmp_path / "b_store.yar"
    old.write_text('rule r { meta: name = "acmeold" id = "kb:acme" strings: $a = "acme old marker" condition: $a }',
                   encoding="utf-8")
    new.write_text('rule r { meta: name = "acmenew" id = "kb:acme" strings: $a = "acme new marker" condition: $a }',
                   encoding="utf-8")
    db = S.load_database(None, "")
    rs = yr.compile_files([old, new], yr.base_ids(db))
    assert [ri.entry["name"] for ri in rs.info.values()] == ["acmenew"]
    assert not rs.match_data(b"\x00acme old marker\x00")
    assert rs.match_data(b"\x00acme new marker\x00")[0][0] == "kb:acme"


def _image(tmp_path) -> Path:
    from test_build_paths import _tar
    img = tmp_path / "img.tar"
    blob = b"\x7fELF" + b"\x00" * 60 + b"\x00AcmeZip v3.1.4 (c) Acme\x00acmezip_inflate_fast\x00" + b"\x00" * 300
    _tar(img, {"/usr/lib/libacmezip.so.3": blob})
    return img


def test_a_scan_runs_rule_files_given_and_records_them(tmp_path):
    from firmbom.scan import scan
    d = tmp_path / "rules"
    d.mkdir()
    (d / "acme.yar").write_text(RULES, encoding="utf-8")
    res = scan(_image(tmp_path), tmp_path / "w", isolate=False, no_packs=True, yara_rules=[d])
    c = next(c for c in res.components if c.name == "acmezip")
    assert c.version == "3.1.4"
    used = [u for u in res.info["packs"]["used"] if u["kind"] == "yara"]
    assert [(u["name"], u["source"]) for u in used] == [("acme.yar", "--yara-rules")]
    assert yr.ENV not in __import__("os").environ  # restored after the scan
    # without the rules: not named
    res2 = scan(_image(tmp_path), tmp_path / "w2", isolate=False, no_packs=True)
    assert not any(c.name == "acmezip" for c in res2.components)


def test_a_store_yara_pack_is_used_by_default(tmp_path):
    from firmbom import packs
    from firmbom.scan import scan
    rule = tmp_path / "acme-rules.yar"
    rule.write_text(RULES, encoding="utf-8")
    store = tmp_path / "store"
    packs.add(rule, "yara", store)
    res = scan(_image(tmp_path), tmp_path / "w", isolate=False, pack_dir=store)
    assert any(c.name == "acmezip" and c.version == "3.1.4" for c in res.components)
    assert any(u["name"] == "acme-rules.yar" and u["kind"] == "yara" for u in res.info["packs"]["used"])
    # a rule file changed after it was installed is skipped, with the reason
    rule_in_store = store / "acme-rules.yar"
    rule_in_store.write_text(RULES + "\n// changed\n", encoding="utf-8")
    res = scan(_image(tmp_path), tmp_path / "w2", isolate=False, pack_dir=store)
    assert not any(c.name == "acmezip" for c in res.components)
    assert any(s["name"] == "acme-rules.yar" for s in res.info["packs"]["skipped"])


def test_a_broken_yara_pack_is_refused_when_the_engine_checks_it(tmp_path):
    """packs takes the engine's compile check as a parameter (the knowledge layer does not import analyze);
    ``firmbom kb add`` and ``kb pull`` pass it."""
    from firmbom import packs
    rule = tmp_path / "broken.yar"
    rule.write_text("rule broken { condition: }\n", encoding="utf-8")
    with pytest.raises(packs.PackError):
        packs.add(rule, "yara", tmp_path / "store", yara_check=yr.check_pack_file)

def test_export_translates_signatures_and_loads_back_as_the_same_signatures(tmp_path, monkeypatch):
    assert yr.to_yara_regex(r"zlib (?P<version>\d+\.\d+(?:\.\d+)?)") == r"zlib (\d+\.\d+(\d+)?)".replace(
        r"(\d+)?", r"(\.\d+)?")
    assert yr.to_yara_regex(r"(?<![\w])foo") is None and yr.to_yara_regex(r"(?i)foo") is None
    text, counts = yr.export_signatures(S.load_database(None, ""))
    assert counts["exported"] > 100 and counts["exported"] + counts["untranslatable"] + counts["no_patterns"] == \
        counts["signatures"]
    base = _bundled_rule_ids()
    out = tmp_path / "fb.yar"
    out.write_text(text, encoding="utf-8")
    monkeypatch.setenv(yr.ENV, str(out))
    S.load_database.cache_clear()
    try:
        db = S.get_database()
        assert db.yara is not None and not [p for p in db.problems if "YARA" in str(p.get("error"))]
        # every exported rule extends its signature: no id beyond those the bundled rule files define
        assert {s for s in db.signatures if s.startswith("yara:")} == base
        # the exported zlib rule finds zlib's banner and its release
        got = {(h.sig, h.version) for h in db.yara_hits(b"\x00deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly "
                                                         b"and Mark Adler\x00")}
        assert ("zlib", "1.2.13") in got
    finally:
        S.load_database.cache_clear()


def test_hits_are_ordered_and_reproducible(rules):
    db = S.get_database()
    data = b"\x00Zenith RTOS 4.2\x00" * 3
    a = [(h.sig, h.version, h.offset) for h in db.yara_hits(data)]
    assert a == sorted(a, key=lambda t: t[2]) and a == [(h.sig, h.version, h.offset) for h in db.yara_hits(data)]
