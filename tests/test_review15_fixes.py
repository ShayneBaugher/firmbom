"""Regressions for the defects found in the 2026-12-13 source review (one test per fix)."""

from __future__ import annotations

import gzip
import io
import zipfile
import zlib
from pathlib import Path

import pytest


def test_changelog_entry_survives_corrupt_deflate(tmp_path):
    from firmbom.compose.compose import _changelog_entry

    p = tmp_path / "changelog.Debian.gz"
    p.write_bytes(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\xff" * 10)
    with pytest.raises(zlib.error):  # what gzip raises: the function must absorb it
        gzip.open(p).read()
    assert _changelog_entry(p) is None


def test_quality_rejects_non_sbom_with_value_error(tmp_path):
    from firmbom.sbomtools import quality

    with pytest.raises(ValueError, match="not a CycloneDX or SPDX"):
        quality.assess_document({"x": 1})
    p = tmp_path / "scan.json"
    p.write_text('{"x": 1}', encoding="utf-8")
    with pytest.raises(ValueError, match="scan.json"):
        quality.assess(p)


def test_spdx_supplier_without_colon(tmp_path):
    from firmbom.sbomtools import sbomio

    doc = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "x",
           "packages": [{"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1", "supplier": "Organization"},
                        {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "1", "supplier": "Organization: Acme"}]}
    p = tmp_path / "x.spdx.json"
    import json
    p.write_text(json.dumps(doc), encoding="utf-8")
    comps = sbomio.read(p)["components"]
    sup = {(c["name"] if isinstance(c, dict) else c.name): (c.get("supplier") if isinstance(c, dict) else c.supplier)
           for c in comps}
    assert sup["a"] is None and sup["b"] == "Acme"


def test_cdx_vex_duplicate_keeps_live_statement():
    from firmbom.vex_io import entries_from_cdx

    doc = {"components": [{"bom-ref": "a", "name": "zlib", "version": "1.2.11", "purl": "pkg:generic/zlib@1.2.11"},
                          {"bom-ref": "b", "name": "zlib", "version": "1.2.11", "purl": "pkg:generic/zlib@1.2.11"}],
           "vulnerabilities": [
               {"id": "CVE-2022-37434", "analysis": {"state": "not_affected", "justification": "code_not_present",
                                                     "detail": "x"}, "affects": [{"ref": "a"}]},
               {"id": "CVE-2022-37434", "analysis": {"state": "exploitable"}, "affects": [{"ref": "b"}]}]}
    out = entries_from_cdx(doc)
    assert len(out) == 1 and out[0]["status"] == "affected"


def test_yarn_berry_multi_range_and_pnpm_v5_peer_keys():
    from firmbom.analyze.detectors.pkg_lockfiles import _pnpm_key, _yarn_name

    assert _yarn_name('"@babel/code-frame@npm:^7.0.0, @babel/code-frame@npm:^7.10.4') == "@babel/code-frame"
    assert _yarn_name("lodash@^4.17.0, lodash@^4.17.21") == "lodash"
    assert _pnpm_key("/react-dom/16.8.0_react@16.8.0") == ("react-dom", "16.8.0")
    assert _pnpm_key("/@babel/core/7.0.0_supports-color@5.5.0") == ("@babel/core", "7.0.0")
    assert _pnpm_key("/@types/node@18.0.0") == ("@types/node", "18.0.0")
    assert _pnpm_key("@scope/1pkg@1.0") == ("@scope/1pkg", "1.0")
    assert _pnpm_key("/@scope/pkg@1.0.0(react@18.0.0)") == ("@scope/pkg", "1.0.0")


def test_all_caps_copyright_banner():
    from firmbom.analyze.licenses import binary_copyright_statements

    assert binary_copyright_statements(["COPYRIGHT 2010 Acme Networks Inc"]) == \
        ["Copyright (c) 2010 Acme Networks Inc"]


def test_sha_crypt_rounds_are_capped():
    import time

    from firmbom.audit import credentials

    field = "$6$rounds=999999999$abcdefgh$" + "x" * 86
    t = time.monotonic()
    assert credentials._hash_matches_default(field, "sha512-crypt") is False
    assert time.monotonic() - t < 5


def test_cna_open_upper_bound_is_a_range():
    from firmbom.vulns.db import _cna_cpe_rows
    from firmbom.vulns.match import _cpe_affected

    item = {"affected": [{"affectedData": [{"vendor": "acme", "product": "widget",
                                            "cpes": ["cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"],
                                            "versions": [{"version": "1.0", "status": "affected",
                                                          "lessThanOrEqual": "*", "versionType": "semver"}]}]}]}
    rows = _cna_cpe_rows(item, "CVE-2099-0001")
    assert len(rows) == 1
    _v, _p, _c, _part, cv, upd, vsi, vse, vei, vee, _x = rows[0]
    hit = {v: _cpe_affected(v, cv, upd, vsi, vse, vei, vee)[0] for v in ("0.9", "1.0", "1.5", "2.0")}
    assert hit == {"0.9": False, "1.0": True, "1.5": True, "2.0": True}
    # with no lower bound either, "*" means every version: too broad, no row
    item["affected"][0]["affectedData"][0]["versions"][0]["version"] = "*"
    assert _cna_cpe_rows(item, "CVE-2099-0001") == []


def test_bundle_verify_refuses_duplicate_members(tmp_path):
    import hashlib
    import warnings

    from firmbom.sbomtools import bundle

    good = b'{"ok": true}'
    p = tmp_path / "b.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns on the duplicate name, which is the point
        with zipfile.ZipFile(p, "w") as z:
            z.writestr(bundle.MANIFEST, f"{hashlib.sha256(good).hexdigest()}  scan/scan.json\n")
            z.writestr("scan/scan.json", b"EVIL")
            z.writestr("scan/scan.json", good)
    res = bundle.verify(p)
    assert res["ok"] is False and any("duplicate" in x for x in res["problems"])


def test_elfmap_short_64bit_header():
    from firmbom.core import elf as elfmap

    assert elfmap.parse(b"\x7fELF\x02\x01" + b"\x00" * 50) is None


def test_sweep_keeps_instruction_across_chunk_boundary():
    capstone = pytest.importorskip("capstone")
    from firmbom.weakness.absint import _sweep

    data = b"\x90" * 65535 + b"\xe8\x00\x00\x00\x00" + b"\x90" * 100
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    calls = [i.address for i in _sweep(cs, data, 0, 1) if i.mnemonic == "call"]
    assert calls == [65535]


def test_vbf_crc_matches_reference():
    from firmbom.extract.handlers.vbf import crc16_ccitt

    def ref(data, crc=0xFFFF):
        for b in data:
            crc ^= b << 8
            for _ in range(8):
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
        return crc

    for data in (b"", b"123456789", bytes(range(256)) * 3):
        assert crc16_ccitt(data) == ref(data)
    assert crc16_ccitt(b"123456789") == 0x29B1  # the CRC-16/CCITT-FALSE check value


def test_multi_release_jar_classes_not_relocated():
    from firmbom.analyze.detectors.java_classes import _table, match_package

    entries, index = _table()
    prefix = next(iter(index))  # any package the table knows
    plain = match_package(prefix + "Foo.class")
    versioned = match_package("META-INF/versions/9/" + prefix + "Foo.class")
    assert plain is not None and versioned == plain


def test_openwrt_stamp_ignores_far_future_times():
    from firmbom.analyze import openwrt_index

    class N:
        def __init__(self, m):
            self.meta = {"mtime": m}

    class Root:
        def __init__(self, nodes):
            self.nodes = nodes

        def lget(self, p):
            return self.nodes.get(p)

    root = Root({"a": N(10 ** 14), "b": N(1_700_000_000)})
    assert openwrt_index._stamp(root, ["a", "b"]) == 1_700_000_000


def test_embedded_sbom_bad_documents_do_not_stop_the_detector():
    from firmbom.analyze.detectors import embedded_sbom

    class Node:
        def __init__(self, path, data):
            self.path = self.rel = path
            self.data = data
            self.size = len(data)

    nodes = [Node("/a/bom.json", b"[" * 200000),
             Node("/b/x.spdx.json", b'{"spdxVersion": "SPDX-2.3", "documentDescribes": [{}], "packages": []}'),
             Node("/c/bom.json", b'{"bomFormat": "CycloneDX", "components": [{"name": "zlib", "version": "1.3"}]}')]

    class View:
        def leaf_files(self):
            return nodes

        def read(self, node, n):
            return node.data[:n]

    out = embedded_sbom.detect_embedded_sbom(View(), None)
    assert any(c.name == "zlib" for c in out)


def test_spdx3_supplier_agent_and_unique_ids():
    from firmbom.model import Component
    from firmbom.output.spdx3 import to_spdx3

    def comp(ref, name, supplier=None):
        return Component(bom_ref=ref, name=name, version="1", type="library", origin="oss", supplier=supplier)

    root = Component(bom_ref="root", name="fw", version=None, type="firmware", origin="proprietary")
    a, b = comp("a b", "a", "Acme Corp"), comp("a-b", "b")
    doc = to_spdx3([a, b], root, {}, "fw")
    graph = doc["@graph"] if "@graph" in doc else doc.get("graph", [])
    ids = [e.get("spdxId") for e in graph if e.get("spdxId")]
    assert len(ids) == len(set(ids))
    sup = next(e["suppliedBy"] for e in graph if e.get("type") == "software_Package" and e.get("name") == "a")
    assert any(e.get("spdxId") == sup and e.get("type") == "Organization" for e in graph)
    empty = to_spdx3([], root, {}, "fw")
    g2 = empty["@graph"] if "@graph" in empty else empty.get("graph", [])
    assert all(e.get("to") for e in g2 if e.get("type") == "Relationship")
