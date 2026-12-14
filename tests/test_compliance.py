"""Licence compliance: categories, expression semantics, flags, potential conflicts and notices."""

import json
from pathlib import Path

from firmbom.audit.compliance import analyze, classify, classify_id, notices


def test_classify_ids():
    assert classify_id("MIT") == "permissive"
    assert classify_id("Apache-2.0") == "permissive"
    assert classify_id("LGPL-2.1-only") == "weak-copyleft"
    assert classify_id("GPL-2.0-only") == "strong-copyleft"
    assert classify_id("AGPL-3.0-or-later") == "network-copyleft"
    # linking and runtime exceptions: the component's own source obligation stays, it does not spread
    assert classify_id("GPL-3.0-or-later WITH GCC-exception-3.1") == "weak-copyleft"
    assert classify_id("GPL-2.0-only WITH Classpath-exception-2.0") == "weak-copyleft"
    assert classify_id("GPL-2.0-only WITH Linux-syscall-note") == "weak-copyleft"
    assert classify_id("GPL-2.0-with-classpath-exception") == "weak-copyleft"
    assert classify_id("LicenseRef-proprietary") == "proprietary"
    assert classify_id("LicenseRef-Acme-Special") == "unknown"


def test_expression_semantics():
    assert classify("MIT OR GPL-2.0-only")[0] == "permissive"  # the distributor picks
    assert classify("MIT AND GPL-2.0-only")[0] == "strong-copyleft"
    assert classify("(MIT OR GPL-2.0-only) AND LGPL-2.1-only")[0] == "weak-copyleft"
    assert classify("")[0] == "unknown"
    assert classify("GPL-2.0-only AND ISC")[1] == ["GPL-2.0-only", "ISC"]


def _comps():
    return [
        {"bom_ref": "app", "name": "acme-app", "version": "1.0", "type": "application", "origin": "proprietary",
         "licenses": ["LicenseRef-proprietary"]},
        {"bom_ref": "tool", "name": "acmetool", "version": "2.0", "type": "application", "origin": "open-source",
         "licenses": ["GPLv2"]},
        {"bom_ref": "gpl", "name": "libacmegpl", "version": "3.1", "type": "library", "licenses": ["GPL-2.0-or-later"]},
        {"bom_ref": "apa", "name": "libacmeapache", "version": "4.0", "type": "library", "licenses": ["Apache 2.0"]},
        {"bom_ref": "lg3", "name": "libacme3", "version": "1.1", "type": "library", "licenses": ["LGPL-3.0-or-later"]},
        {"bom_ref": "crt", "name": "libacmecrt", "version": "9", "type": "library",
         "licenses": ["GPL-3.0-or-later WITH GCC-exception-3.1"]},
        {"bom_ref": "os", "name": "AcmeOS", "version": "5", "type": "operating-system", "licenses": []},
        {"bom_ref": "x", "name": "acme-blob", "version": None, "type": "file", "licenses": []},
    ]


def test_analyze_flags_and_conflicts():
    deps = {"app": ["gpl", "crt", "apa"], "tool": ["apa", "lg3", "crt", "gpl"]}
    r = analyze(_comps(), deps)
    s = r["summary"]
    assert s["components"] == 7  # the distribution identity is not counted
    # libacmecrt (GCC runtime exception) is weak copyleft: its own source, nothing it is linked into
    assert (s["permissive"], s["weak-copyleft"], s["strong-copyleft"], s["proprietary"], s["unknown"]) == (1, 2, 2, 1, 1)
    conf = {(c["component"], c["library"]) for c in r["conflicts"]}
    assert conf == {("acme-app", "libacmegpl"), ("acmetool", "libacmeapache"), ("acmetool", "libacme3")}, conf
    flags = {c["name"]: c.get("flags", []) for c in r["components"]}
    assert any("installation information" in f for f in flags["libacme3"])
    assert any("NOTICE" in f for f in flags["libacmeapache"])
    assert not flags["libacmecrt"]


def test_notices_and_cli(tmp_path: Path, capsys):
    from firmbom.cli import main
    text = notices(_comps(), "AcmeBox 1.0")
    assert "**libacmeapache** 4.0: Apache-2.0" in text and "acme-app" not in text.replace("AcmeBox", "")
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps({"root": {"name": "AcmeBox"}, "components": _comps(),
                                "dependencies": {"app": ["gpl"]}}), encoding="utf-8")
    out, nt = tmp_path / "lic.json", tmp_path / "NOTICES.md"
    assert main(["licenses", str(scan), "--json", str(out), "--notices", str(nt)]) == 0
    assert "1 potential conflicts" in capsys.readouterr().out
    assert json.loads(out.read_text())["conflicts"][0]["library"] == "libacmegpl"
    assert nt.read_text(encoding="utf-8").startswith("# Third-party software in AcmeBox")


def test_licence_policy_deny_respects_or_choice():
    from firmbom.audit.compliance import forced, policy
    deny = lambda t: t.startswith("GPL-3.0")
    assert forced("MIT OR GPL-3.0-only", deny) == []
    assert forced("MIT AND GPL-3.0-only", deny) == ["GPL-3.0-only"]
    assert forced("(MIT OR GPL-3.0-only) AND GPL-3.0-or-later", deny) == ["GPL-3.0-or-later"]
    rows = analyze([
        {"bom_ref": "a", "name": "acme-dual", "version": "1", "type": "library", "licenses": ["MIT OR GPL-3.0-only"]},
        {"bom_ref": "b", "name": "acme-gpl3", "version": "2", "type": "application", "licenses": ["GPL-3.0-or-later"]},
        {"bom_ref": "c", "name": "acme-agpl", "version": "3", "type": "application", "licenses": ["AGPL-3.0-only"]},
        {"bom_ref": "d", "name": "acme-none", "version": "4", "type": "application"},
    ], {})["components"]
    bad = {b["name"]: b["reasons"] for b in policy(rows, ["network-copyleft"], ["gpl-3.0*"])}
    assert set(bad) == {"acme-gpl3", "acme-agpl"}
    assert bad["acme-agpl"] == ["category network-copyleft"]
    assert bad["acme-gpl3"] == ["denied licence GPL-3.0-or-later"]
    assert {b["name"] for b in policy(rows, ["unknown"])} == {"acme-none"}

def test_licence_policy_runtime_exception_needs_explicit_pattern():
    from firmbom.audit.compliance import policy
    rows = analyze([{"bom_ref": "a", "name": "acme-rt", "version": "1", "type": "library",
                     "licenses": ["GPL-3.0-or-later WITH GCC-exception-3.1"]}], {})["components"]
    assert policy(rows, deny=["GPL-3.0*"]) == []
    assert len(policy(rows, deny=["GPL-3.0* WITH *"])) == 1