"""A versionless component named as a Debian documentation directory takes the release of the first entry of that
directory's changelog.Debian.gz. Invented names only."""

from __future__ import annotations

import gzip
from pathlib import Path
from types import SimpleNamespace

from firmbom.compose.compose import Composer, _changelog_release


def _gz(tmp_path: Path, name: str, text: str) -> Path:
    p = tmp_path / name
    with gzip.open(p, "wb") as f:
        f.write(text.encode("utf-8"))
    return p


ENTRY = "acme-lib (1:2.3.4-1+b1) bookworm; urgency=medium\n\n  * Fix the frobnicator.\n\n -- Dev <dev@example.org>\n"


def test_first_entry_release_is_read(tmp_path):
    assert _changelog_release(_gz(tmp_path, "c.gz", ENTRY)) == "1:2.3.4-1+b1"
    assert _changelog_release(_gz(tmp_path, "d.gz", "widget (0.9) noble; urgency=low\n")) == "0.9"


def test_other_files_give_no_release(tmp_path):
    plain = tmp_path / "plain.gz"
    plain.write_bytes(b"acme-lib (1.0-1) unstable; urgency=medium\n")  # not gzip
    assert _changelog_release(plain) is None
    assert _changelog_release(_gz(tmp_path, "empty.gz", "")) is None
    # an upstream changelog: no suite and urgency line
    assert _changelog_release(_gz(tmp_path, "up.gz", "Version 1.2 - bug fixes\n")) is None


class _Node(SimpleNamespace):
    pass


def _view(nodes):
    class V:
        def leaf_files(self):
            return nodes

        def blob_path(self, n):
            return n.blob

    return V()


def _comp(name, version=None, **kw):
    base = dict(name=name, version=version, type="library", embedded_in=None, properties={}, evidence=[])
    base.update(kw)
    return SimpleNamespace(**base)


def _run(tmp_path, comps, docs):
    """docs: {doc dir name: changelog text}. Returns the composer stand-in after the pass."""
    nodes = []
    for pkg, text in docs.items():
        path = f"/usr/share/doc/{pkg}/changelog.Debian.gz"
        nodes.append(_Node(rel=path, path=path, size=100, blob=_gz(tmp_path, f"{pkg}.gz", text)))
    fake = SimpleNamespace(view=_view(nodes), comps={c.name: c for c in comps})
    Composer._debian_changelog_versions(fake)
    return fake


def test_versionless_component_named_as_its_doc_directory_takes_the_release(tmp_path):
    c = _comp("acme-lib")
    fake = _run(tmp_path, [c], {"acme-lib": ENTRY})
    assert c.version == "1:2.3.4-1+b1"
    assert c.evidence[-1].method == "debian:changelog"
    assert len(fake.comps) == 1  # no component is added


def test_component_with_a_release_keeps_it(tmp_path):
    c = _comp("acme-lib", "9.9")
    _run(tmp_path, [c], {"acme-lib": ENTRY})
    assert c.version == "9.9" and c.evidence == []


def test_name_must_match_exactly_not_by_stripped_digits(tmp_path):
    # libssl1.1 and libssl3 share a stripped base; only the exact name takes a release
    c = _comp("libssl1.1")
    _run(tmp_path, [c], {"libssl3": "openssl (3.0.1-1) jammy; urgency=medium\n"})
    assert c.version is None and c.evidence == []


def test_embedded_copies_and_firmware_are_left_alone(tmp_path):
    inner = _comp("acme-lib", embedded_in="/opt/bundle/acme.bin")
    fw = _comp("acme-lib", type="firmware")
    crypto = _comp("acme-lib", type="cryptographic-asset")
    for c in (inner, fw, crypto):
        assert c.version is None
    for c in (inner, fw, crypto):
        _run(tmp_path, [c], {"acme-lib": ENTRY})
        assert c.version is None and c.evidence == []


def test_source_package_property_can_name_the_doc_directory(tmp_path):
    c = _comp("acme-runtime", properties={"firmbom:source_package": "acme-lib"})
    _run(tmp_path, [c], {"acme-lib": ENTRY})
    assert c.version == "1:2.3.4-1+b1"


def test_no_changelog_no_change(tmp_path):
    c = _comp("acme-lib")
    fake = SimpleNamespace(view=_view([]), comps={"acme-lib": c})
    Composer._debian_changelog_versions(fake)
    assert c.version is None
