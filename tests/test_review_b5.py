"""Regression tests for review batch B5: determinism, document identity, match provenance, dependency selection."""

from __future__ import annotations

from types import SimpleNamespace

from firmbom.model import Component
from firmbom.output.cyclonedx import to_cyclonedx
from firmbom.output.docid import document_uuid
from firmbom.output.spdx3 import to_spdx3
from firmbom.vulns.match import _lowest_bound


def _root(mtime: str | None = "1700000000") -> Component:
    props = {"firmbom:input_file": "acme.img", **({"firmbom:input_mtime": mtime} if mtime else {})}
    return Component("root", "acme.img", None, "firmware", "unknown", hashes={"SHA-256": "ab" * 32},
                     properties=props)


def _lib() -> Component:
    return Component("lib", "acmelib", "1.0", "library", "oss", purl="pkg:generic/acmelib@1.0")


# ---- H15: comparator ties settle lexically, whatever the input order ----------------------------------------------
def test_tied_bounds_pick_one_whatever_the_order():
    a, b = ("1.0", True), ("1.0.0", True)
    assert _lowest_bound([a, b]) == _lowest_bound([b, a])


# ---- H15: the input's modification time is not part of a document's identity --------------------------------------
def test_serial_ignores_input_mtime(monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    one = to_cyclonedx([_lib()], _root("1700000000"), {}, {})
    two = to_cyclonedx([_lib()], _root("1800000000"), {}, {})
    assert one["metadata"]["timestamp"] != two["metadata"]["timestamp"]  # still reported
    assert one["serialNumber"] == two["serialNumber"]
    assert to_cyclonedx([], _root(), {}, {})["serialNumber"] != one["serialNumber"]  # content still counts


def test_document_uuid_scrubs_acquisition_properties():
    r = _root()
    c1 = {"properties": [{"name": "firmbom:input_mtime", "value": "1"}, {"name": "acme", "value": "x"}]}
    c2 = {"properties": [{"name": "firmbom:input_mtime", "value": "2"}, {"name": "acme", "value": "x"}]}
    assert document_uuid(r, "k", c1) == document_uuid(r, "k", c2)


# ---- M7: SPDX 3 documents of different content get different identifiers ------------------------------------------
def test_spdx3_iri_depends_on_content(monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)

    def doc_id(comps, root):
        g = to_spdx3(comps, root, {}, "acme")["@graph"]
        return next(e["spdxId"] for e in g if e["type"] == "SpdxDocument")

    assert doc_id([], _root()) != doc_id([_lib()], _root())
    assert doc_id([_lib()], _root("1")) == doc_id([_lib()], _root("2"))
    g = to_spdx3([_lib()], _root(), {}, "acme")["@graph"]
    assert not any("urn:firmbom:spdx3-base" in str(e) for e in g)


# ---- M3: the key that matched is the evidence ----------------------------------------------------------------------
def test_build_id_match_is_not_presented_as_content():
    from firmbom.knowledge.known_files import candidates
    entry = {"type": "deb", "name": "libacme1", "version": "1.0-1"}
    db = {"files": {}, "build_ids": {"0123456789abcdef0123": entry}}
    node = SimpleNamespace(path="/usr/lib/libacme.so.1", sha256="cd" * 32, meta={}, kind="file")
    (c,) = candidates([node], db, build_id_of={"cd" * 32: "0123456789abcdef0123"})
    assert c.properties["firmbom:known_file_keys"] == "build-id"
    (ev,) = c.evidence
    assert ev.quote.startswith("build-id:0123456789abcdef0123") and "measured sha256:" in ev.quote
    assert "not compared" in ev.detail


# ---- M8: the loader's search order, $ORIGIN expanded -----------------------------------------------------------------
def test_loader_dirs_follow_runpath_then_defaults():
    from firmbom.compose.compose import _loader_dirs, _multiarch_dir
    dirs = _loader_dirs("/opt/acme/bin/acmed", {"runpath": "$ORIGIN/../lib:/opt/shared", "rpath": "/ignored"})
    assert dirs[:2] == ["/opt/acme/lib", "/opt/shared"] and "/ignored" not in dirs and "/usr/lib" in dirs
    assert _loader_dirs("/bin/x", {"rpath": "/r"})[0] == "/r"
    assert _multiarch_dir("/usr/lib/x86_64-linux-gnu") and not _multiarch_dir("/opt/acme/lib")
