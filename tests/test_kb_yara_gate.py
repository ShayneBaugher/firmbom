"""tools/kb_yara_gate.py and the string filters of tools/kb_yara_rules.py (invented projects)."""

from __future__ import annotations

import json
import lzma
import sys
from pathlib import Path

import pytest

from firmbom.analyze.rules import yara as yr

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import kb_yara_gate as gate  # noqa: E402
import kb_yara_rules as gen  # noqa: E402

pytestmark = pytest.mark.skipif(not yr.available(), reason="yara-python not installed")


@pytest.mark.parametrize("s, cited", [
    ("NOTE: failed to measure MTU (requires OpenVPN 1.5 or higher at other end of connection).", True),
    ("GnuTLS version 3.6.0 or later is required", True),
    ("Bus Pirate firmware 6.1 and older does not support SPI speeds above 2 MHz", True),
    ("This promise is deprecated since CFEngine version 3.1 and is ignored.", True),
    ("OpenVPN 2.3.1 arm-unknown-linux-gnu", False),
    ("Debian APT-HTTP/1.3 (", False),
    ("cannot read the configuration file", False),
])
def test_a_string_quoting_another_release_is_no_rule_string(s, cited):
    assert gen.cites_release(s) is cited


def test_a_citing_string_is_not_usable():
    assert not gen._usable("requires OpenVPN 1.5 or higher at the other end")
    assert gen._usable("cannot reach the management interface of the tunnel")


@pytest.mark.parametrize("s, generic", [
    ("Header is corrupt", True),
    ("Cannot open temp file", True),
    ("Invalid regular expression", True),
    ("tdb_open_ex: called with name == NULL", False),     # an identifier
    ("acmecodec: cannot open stream", False),            # the project's name
    ("Short options are prefixed by \"-\" instead of by \"--\".", False),  # an option, and long
    ("the table has more than four plain words here", False),  # five words
    ("failed to set I/O device to raw mode: %s", False),  # a path-like I/O and many words
])
def test_generic_messages(s, generic):
    assert gen.generic_message(s, {"acmecodec"}) is generic


def _rule(ident, s, n, need, version=False):
    meta = ['    name = "' + ident[3:] + '"', '    origin = "open-source"', f'    id = "kb:{ident[3:]}"']
    return gate.Rule(ident, meta, [t.replace('"', '\\"') for t in s], n, ["Acme "] if version else [], need, version)


def test_parse_and_render_round_trip_the_generated_layout(tmp_path):
    r = _rule("kb_acme", [f"acme frame error {i:02d} seen" for i in range(8)], ["acme: init failed"], 3, True)
    text = "// head\n\n" + r.render()
    head, rules = gate.parse(text)
    assert head == "// head" and len(rules) == 1
    assert rules[0].render() == r.render()


def test_retarget_keeps_the_condition_or_gives_up():
    r = _rule("kb_acme", [f"acme frame error {i:02d} seen" for i in range(8)], ["acme: init failed"], 3)
    assert gate.retarget(r, {r.s[0], r.s[1]}).need == 3
    assert gate.retarget(r, set(r.s[:4])) is None                       # fewer than MIN_STRINGS left
    assert gate.retarget(r, {r.n[0]}) is None                           # the name anchor gone: not enough to stand alone


def test_the_gate_tightens_or_removes_what_names_a_component_the_image_lacks(tmp_path):
    own = [f"zenith frame error {i:02d} was seen here" for i in range(10)]
    anchors = ["zenith: init failed"]
    a = _rule("kb_zenith", own, anchors, 3)
    other_own = [f"quark packet drop {i:02d} was noted there" for i in range(8)]
    b = _rule("kb_quark", other_own + ["quark: cannot start"], [], 3)
    c = _rule("kb_cites", own[:7] + ["acme requires zenith 1.5 or higher in the peer"], anchors, 3)
    rules = tmp_path / "kb.yar"
    rules.write_text("// head\n\n" + "\n".join(r.render() for r in (a, b, c)), encoding="utf-8")
    # releases of the projects (the generator's raw strings)
    for name, strs in (("kb_zenith", own + anchors), ("kb_quark", other_own + ["quark: cannot start"]),
                       ("kb_cites", own[:7] + ["acme requires zenith 1.5 or higher in the peer"] + anchors)):
        (tmp_path / "raw").mkdir(exist_ok=True)
        with lzma.open(tmp_path / "raw" / f"{name[3:]}.json.xz", "wt", encoding="utf-8") as f:
            json.dump({"project": name[3:], "releases": [{"version": v, "strings": strs} for v in ("1", "2", "3")]}, f)
    # the image holds quark only; a file of it carries zenith's strings 0..5 and its anchor (the host quotes them)
    neg = tmp_path / "neg" / "img"
    neg.mkdir(parents=True)
    host = neg / "host.bin"
    host.write_bytes(b"\x00".join(s.encode() for s in own[:6] + anchors + other_own[:4]) + b"\x00")
    truth = tmp_path / "truth"
    truth.mkdir()
    (truth / "img.cdx.json").write_text(json.dumps({"components": [{"name": "quark", "version": "1"}]}), encoding="utf-8")
    files = tmp_path / "files.json"
    files.write_text(json.dumps([["img", str(host)]]), encoding="utf-8")
    out, rep = tmp_path / "out.yar", tmp_path / "out.gate.json"
    assert gate.analyse(rules, files, truth, [tmp_path], None, out, rep) == 0
    report = json.loads(rep.read_text(encoding="utf-8"))["rules"]
    # zenith: its strings are in the host; without the 6 + 1 matched ones too few remain: removed
    assert report["kb_zenith"]["action"] == "removed"
    assert report["kb_zenith"]["negatives"][0]["image"] == "img"
    # quark is in the image's truth: untouched
    assert "kb_quark" not in report
    # the citing string is dropped (the rule's other strings still match all releases), the rule then fires on the
    # host as well (7 strings, 6 matched there) and goes with the negatives
    assert {d["reason"] for d in report["kb_cites"]["dropped"]} >= {"cites another release"}
    kept = out.read_text(encoding="utf-8")
    assert "rule kb_quark" in kept and "rule kb_zenith" not in kept
    assert "requires zenith 1.5" not in kept
