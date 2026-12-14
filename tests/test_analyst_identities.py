"""Analyst-confirmed identities: an analyst's identity for a file, by its SHA-256, applied by the scan."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from firmbom.sbomtools import analyst
from firmbom.knowledge import known_files
from firmbom.cli import main
from firmbom.output.cyclonedx import to_cyclonedx
from firmbom.scan import scan

from test_build_paths import _tar
from test_known_files import ACMELIB, ACMETOOL, _with_db

ACME_SHA = hashlib.sha256(ACMELIB).hexdigest()
TOOL_SHA = hashlib.sha256(ACMETOOL).hexdigest()
UNSEEN_SHA = hashlib.sha256(b"not in the image").hexdigest()


def _entry(sha: str, name: str = "acme-render", version: str = "2.4.1", **extra) -> dict:
    base = {"sha256": sha, "name": name, "version": version, "confirmed_by": "analyst-a",
            "confirmed_at": "2026-12-09T10:00:00Z", "note": "matches the vendor build on the bench"}
    return {**base, **extra}


def _doc(*entries: dict) -> dict:
    return {"format": analyst.FORMAT, "entries": list(entries)}


def _write(path: Path, doc) -> Path:
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _product(path: Path) -> Path:
    _tar(path, {"/opt/acme/lib/librender.so": ACMELIB, "/opt/acme/bin/render-helper": ACMETOOL,
                "/etc/acme.conf": b"mode=fast\n" * 40})
    return path


def _named(result, name: str):
    return next(c for c in result.components if c.name == name)


def test_identity_applied_with_basis_and_who_when_why(tmp_path: Path):
    product = _product(tmp_path / "product.tar")
    doc = analyst.validate(_doc(_entry(ACME_SHA, supplier="Acme Devices", cpe="acme:render",
                                       licence="Proprietary", origin="proprietary")))
    r = scan(product, tmp_path / "w", isolate=False, analyst_identities=doc)
    c = next(c for c in r.components if any(f.endswith("/librender.so") for f in c.files))
    assert c.name == "acme-render" and c.version == "2.4.1"
    assert c.purl and c.purl.startswith("pkg:generic/") and "acme-render@2.4.1" in c.purl
    assert c.cpe == "cpe:2.3:a:acme:render:2.4.1:*:*:*:*:*:*:*" and c.supplier == "Acme Devices" and c.origin == "proprietary"
    assert c.licenses == ["Proprietary"]
    p = c.properties
    assert p["firmbom:identity_basis"] == "analyst-confirmed"
    assert p["firmbom:analyst_confirmed_by"] == "analyst-a"
    assert p["firmbom:analyst_confirmed_at"] == "2026-12-09T10:00:00Z"
    assert p["firmbom:analyst_note"] == "matches the vendor build on the bench"
    assert "firmbom:identity_replaced" not in p
    assert any(e.method == "analyst-confirmed" for e in c.evidence)
    assert r.info["analyst_identities_sha256"] == analyst.digest(doc)
    assert r.info["analyst_identities_applied"] == 1
    assert r.info["analyst_identities_loaded"] == 1


def test_override_of_a_public_known_file_is_recorded(tmp_path: Path):
    learn = tmp_path / "with-db.tar"
    _with_db(learn)
    db = known_files.build(scan(learn, tmp_path / "wl", isolate=False))
    product = _product(tmp_path / "product.tar")
    plain = scan(product, tmp_path / "w0", isolate=False, known_files=db)
    assert any(c.name == "libacmerender" for c in plain.components)  # the public identity is what it was
    doc = analyst.validate(_doc(_entry(ACME_SHA)))
    r = scan(product, tmp_path / "w1", isolate=False, known_files=db, analyst_identities=doc)
    assert not any(c.name == "libacmerender" for c in r.components)
    c = _named(r, "acme-render")
    assert c.properties["firmbom:identity_basis"] == "analyst-confirmed"
    assert c.properties["firmbom:identity_replaced"] == "libacmerender 4.7.2-1 (known-file)"


def test_files_of_one_identity_form_one_component(tmp_path: Path):
    product = _product(tmp_path / "product.tar")
    doc = analyst.validate(_doc(_entry(ACME_SHA), _entry(TOOL_SHA)))
    r = scan(product, tmp_path / "w", isolate=False, analyst_identities=doc)
    owners = [c for c in r.components if c.name == "acme-render"]
    assert len(owners) == 1, [(c.name, c.version) for c in r.components]
    assert sorted(f.rsplit("/", 1)[-1] for f in owners[0].files) == ["librender.so", "render-helper"]
    assert owners[0].properties["firmbom:analyst_entries"] == "2"


def test_no_entry_for_the_image_changes_nothing(tmp_path: Path):
    product = _product(tmp_path / "product.tar")
    plain = scan(product, tmp_path / "w0", isolate=False)
    doc = analyst.validate(_doc(_entry(UNSEEN_SHA)))
    r = scan(product, tmp_path / "w1", isolate=False, analyst_identities=doc)
    assert [(c.name, c.version, c.origin, sorted(c.files)) for c in r.components] == \
        [(c.name, c.version, c.origin, sorted(c.files)) for c in plain.components]
    assert not any("firmbom:identity_basis" in c.properties and c.properties["firmbom:identity_basis"] ==
                   "analyst-confirmed" for c in r.components)
    assert r.info["analyst_identities_applied"] == 0
    assert r.info["analyst_identities_sha256"] == analyst.digest(doc)


def test_same_entries_give_byte_identical_output(tmp_path: Path):
    product = _product(tmp_path / "product.tar")
    doc = analyst.validate(_doc(_entry(TOOL_SHA, name="acme-tools", version="1.0"), _entry(ACME_SHA)))
    shuffled = analyst.validate(_doc(_entry(ACME_SHA), _entry(TOOL_SHA, name="acme-tools", version="1.0")))
    outs = []
    for i, d in enumerate((doc, shuffled, doc)):
        r = scan(product, tmp_path / f"w{i}", isolate=False, analyst_identities=d)
        outs.append(json.dumps(to_cyclonedx(r.components, r.root, r.dependencies, r.info, None), sort_keys=True))
    assert outs[0] == outs[1] == outs[2]


def test_cli_applies_the_document_and_refuses_a_malformed_one(tmp_path: Path, capsys):
    product = _product(tmp_path / "product.tar")
    good = _write(tmp_path / "good.json", _doc(_entry(ACME_SHA)))
    out = tmp_path / "out"
    assert main(["scan", str(product), "-o", str(out), "--no-isolate", "--analyst-identities", str(good)]) == 0
    doc = json.loads((out / "sbom.cdx.json").read_text(encoding="utf-8"))
    names = {c["name"]: c for c in doc["components"]}
    assert "acme-render" in names
    props = {p["name"]: p["value"] for p in names["acme-render"]["properties"]}
    assert props["firmbom:identity_basis"] == "analyst-confirmed"
    bad = _write(tmp_path / "bad.json", _doc(_entry("ABC")))
    assert main(["scan", str(product), "-o", str(tmp_path / "o2"), "--no-isolate", "--analyst-identities", str(bad)]) == 2
    assert "sha256" in capsys.readouterr().err


BAD_CASES = {
    "sha256 not hex": (_entry("A" * 64), "sha256"),
    "sha256 too short": (_entry("ab" * 31), "sha256"),
    "no note": (_entry(ACME_SHA, note=None), "note"),
    "empty note": (_entry(ACME_SHA, note=""), "note"),
    "missing who": ({k: v for k, v in _entry(ACME_SHA).items() if k != "confirmed_by"}, "missing confirmed_by"),
    "bad version": (_entry(ACME_SHA, version="2.4 1;rm"), "version"),
    "bad time": (_entry(ACME_SHA, confirmed_at="2026-13-40T10:00:00Z"), "confirmed_at"),
    "bad cpe": (_entry(ACME_SHA, cpe="Acme Render"), "cpe"),
    "bad origin": (_entry(ACME_SHA, origin="vendor"), "origin"),
    "unknown key": (_entry(ACME_SHA, colour="blue"), "unknown key"),
    "control character": (_entry(ACME_SHA, name="acme\x07render"), "name"),
    "two identities for one file": (None, "second identity"),
}


@pytest.mark.parametrize("case", sorted(BAD_CASES))
def test_malformed_documents_are_refused_with_the_reason(case):
    entry, reason = BAD_CASES[case]
    doc = _doc(_entry(ACME_SHA), _entry(ACME_SHA, name="acme-other")) if entry is None else _doc(entry)
    with pytest.raises(ValueError, match=reason):
        analyst.validate(doc)


def test_wrong_format_and_not_json_are_refused(tmp_path: Path):
    with pytest.raises(ValueError, match="not a firmbom-analyst-identities/1 document"):
        analyst.validate({"format": "firmbom-known-files/1", "files": {}})
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="not JSON"):
        analyst.load(broken)
