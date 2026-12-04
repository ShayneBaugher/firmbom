"""Licence compliance: categories, expression semantics, flags, potential conflicts and notices."""

import json
from pathlib import Path

from firmbom.compliance import analyze, classify, classify_id, notices


def test_classify_ids():
    assert classify_id("MIT") == "permissive"
    assert classify_id("Apache-2.0") == "permissive"
    assert classify_id("LGPL-2.1-only") == "weak-copyleft"
    assert classify_id("GPL-2.0-only") == "strong-copyleft"
    assert classify_id("AGPL-3.0-or-later") == "network-copyleft"
    assert classify_id("GPL-3.0-or-later WITH GCC-exception-3.1") == "permissive"  # runtime library exception
    assert classify_id("GPL-2.0-only WITH Classpath-exception-2.0") == "weak-copyleft"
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
    assert (s["permissive"], s["weak-copyleft"], s["strong-copyleft"], s["proprietary"], s["unknown"]) == (2, 1, 2, 1, 1)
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
