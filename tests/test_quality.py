from __future__ import annotations

import json
from pathlib import Path

from firmbom.analyze.detectors.pkg_lang import _npm_person
from firmbom.sbomtools.quality import assess


def _write(tmp_path: Path, doc: dict) -> Path:
    p = tmp_path / "sbom.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def test_cyclonedx_minimum_elements(tmp_path: Path):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "metadata": {"timestamp": "2026-01-01T00:00:00Z", "tools": {"components": [{"name": "firmbom"}]}},
           "components": [
               {"bom-ref": "a", "name": "acmelib", "version": "1.0", "purl": "pkg:generic/acmelib@1.0",
                "supplier": {"name": "Acme"}, "licenses": [{"expression": "MIT"}],
                "components": [{"bom-ref": "a1", "name": "acmelib-sub", "version": "1.0",
                                "cpe": "cpe:2.3:a:acme:sub:1.0:*:*:*:*:*:*:*", "supplier": {"name": "Acme"}}]},
               {"bom-ref": "b", "name": "acmetool", "purl": "pkg:generic/acmetool"},
               {"type": "cryptographic-asset", "name": "AES"}],
           "dependencies": [{"ref": "a", "dependsOn": []}]}
    r = assess(_write(tmp_path, doc))
    assert r["components"] == 3
    assert r["elements"]["supplier"]["present"] == 2
    assert r["elements"]["version"]["present"] == 2
    assert r["elements"]["dependencies"]["present"] == 2  # a (empty dependsOn still states it) and nested a1
    assert r["components_meeting_minimum"] == 2
    assert not r["meets_ntia_minimum"]
    assert r["missing"]["supplier"] == ["acmetool"]
    assert r["document"] == {"author": True, "timestamp": True}


def test_spdx_minimum_elements(tmp_path: Path):
    doc = {"spdxVersion": "SPDX-2.3", "creationInfo": {"created": "2026-01-01T00:00:00Z",
                                                       "creators": ["Tool: firmbom"]},
           "packages": [
               {"SPDXID": "SPDXRef-a", "name": "acmelib", "versionInfo": "1.0", "supplier": "Organization: Acme",
                "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/acmelib@1.0"}],
                "licenseConcluded": "MIT"},
               {"SPDXID": "SPDXRef-crypto-x", "name": "AES"}],
           "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                              "relatedSpdxElement": "SPDXRef-a"},
                             {"spdxElementId": "SPDXRef-a", "relationshipType": "DEPENDS_ON",
                              "relatedSpdxElement": "SPDXRef-b"}]}
    r = assess(_write(tmp_path, doc))
    assert r["components"] == 1
    assert r["meets_ntia_minimum"] and r["score"] == 100.0


def test_npm_person_names():
    assert _npm_person("Acme Dev <dev@acme.example> ") == "Acme Dev <dev@acme.example>"
    assert _npm_person({"name": "Acme Dev", "email": "dev@acme.example"}) == "Acme Dev"
    assert _npm_person(["x"]) is None
