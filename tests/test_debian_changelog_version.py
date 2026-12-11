"""A versionless component takes the release that a Debian changelog in the image names for its source package: the
first entry of /usr/share/doc/<binary>/changelog.Debian.gz. Invented names only."""

from __future__ import annotations

import gzip
from pathlib import Path
from types import SimpleNamespace

from firmbom.compose.compose import Composer, _changelog_entry


def _gz(tmp_path: Path, name: str, text: str) -> Path:
    p = tmp_path / name
    with gzip.open(p, "wb") as f:
        f.write(text.encode("utf-8"))
    return p


ENTRY = "acme-lib (1:2.3.4-1+b1) bookworm; urgency=medium\n\n  * Fix the frobnicator.\n\n -- Dev <dev@example.org>\n"


def test_first_entry_names_source_and_release(tmp_path):
    assert _changelog_entry(_gz(tmp_path, "c.gz", ENTRY)) == ("acme-lib", "1:2.3.4-1+b1")
    assert _changelog_entry(_gz(tmp_path, "d.gz", "widget (0.9) noble; urgency=low\n")) == ("widget", "0.9")


def test_other_files_give_no_entry(tmp_path):
    plain = tmp_path / "plain.gz"
    plain.write_bytes(b"acme-lib (1.0-1) unstable; urgency=medium\n")  # not gzip
    assert _changelog_entry(plain) is None
    assert _changelog_entry(_gz(tmp_path, "empty.gz", "")) is None
    assert _changelog_entry(_gz(tmp_path, "up.gz", "Version 1.2 - bug fixes\n")) is None  # upstream, no suite


class _Node(SimpleNamespace):
    pass


def _view(nodes):
    class V:
        # the scan unpacks the gzip changelog: the .gz node is extracted, so it is not a leaf but is a file
        def leaf_files(self):
            return [n for n in nodes if not n.extracted]

        def files(self):
            return nodes

        def blob_path(self, n):
            return n.blob

    return V()


def _comp(name, version=None, **kw):
    base = dict(name=name, version=version, type="library", embedded_in=None, properties={}, evidence=[], files=[])
    base.update(kw)
    return SimpleNamespace(**base)


def _run(tmp_path, comps, changelogs):
    """changelogs: {binary doc directory: changelog text}. Runs the pass on the stand-in composer and returns it."""
    nodes = []
    for binary, text in changelogs.items():
        path = f"/usr/share/doc/{binary}/changelog.Debian.gz"
        nodes.append(_Node(rel=path, path=path, size=100, extracted=True, blob=_gz(tmp_path, f"{binary}.gz", text)))
    fake = SimpleNamespace(view=_view(nodes), comps={c.name: c for c in comps})
    Composer._debian_changelog_versions(fake)
    return fake


def test_versionless_component_takes_its_source_release(tmp_path):
    c = _comp("acme-lib")
    fake = _run(tmp_path, [c], {"acme-lib": ENTRY})
    assert c.version == "1:2.3.4-1+b1"
    assert c.evidence[-1].method == "debian:changelog"
    assert len(fake.comps) == 1  # no component is added


def test_binary_package_changelog_names_the_source(tmp_path):
    # the library's binary package (libacme1) ships its source's changelog ("acme"); the component is named as the
    # project ("libacme" has the base name of "acme")
    c = _comp("libacme")
    _run(tmp_path, [c], {"libacme1": "acme (1:2.3.4-1+b1) bookworm; urgency=medium\n"})
    assert c.version == "1:2.3.4-1+b1"


def test_component_with_a_release_keeps_it(tmp_path):
    c = _comp("acme-lib", "9.9")
    _run(tmp_path, [c], {"acme-lib": ENTRY})
    assert c.version == "9.9" and c.evidence == []


def test_different_source_is_not_matched_by_digits(tmp_path):
    # libssl1.1 and libssl3 share a stripped base "ssl"; the changelog names openssl, which is neither
    c = _comp("libssl1.1")
    _run(tmp_path, [c], {"libssl3": "openssl (3.0.1-1) jammy; urgency=medium\n"})
    assert c.version is None and c.evidence == []


def test_source_with_several_releases_gives_none(tmp_path):
    c = _comp("acme-cc")
    _run(tmp_path, [c], {"acme-cc12": "acme-cc (12.2.0-1) bookworm; urgency=medium\n",
                         "acme-cc13": "acme-cc (13.1.0-2) bookworm; urgency=medium\n"})
    assert c.version is None


def test_embedded_copies_and_firmware_are_left_alone(tmp_path):
    for c in (_comp("acme-lib", embedded_in="/opt/bundle/acme.bin"), _comp("acme-lib", type="firmware"),
              _comp("acme-lib", type="cryptographic-asset")):
        _run(tmp_path, [c], {"acme-lib": ENTRY})
        assert c.version is None and c.evidence == []


def test_source_package_property_can_name_the_source(tmp_path):
    c = _comp("acme-runtime", properties={"firmbom:source_package": "acme-lib"})
    _run(tmp_path, [c], {"acme-lib": ENTRY})
    assert c.version == "1:2.3.4-1+b1"


NSL = "acme-nsl (1.3.0-2) unstable; urgency=medium\n"


def test_soname_major_in_binary_name_must_match_the_component_library(tmp_path):
    # a copy of the other major (libacme.so.1 owned by another package) is not the library the package ships
    other = _comp("acme-lib", files=["/usr/lib/x86_64-linux-gnu/libacme.so.1"])
    _run(tmp_path, [other], {"acme-nsl2": NSL.replace("acme-nsl", "acme-lib")})
    assert other.version is None
    own = _comp("acme-lib", files=["/usr/lib/x86_64-linux-gnu/libacme.so.2.0.1"])
    _run(tmp_path, [own], {"acme-nsl2": NSL.replace("acme-nsl", "acme-lib")})
    assert own.version == "1.3.0-2"


def test_binary_without_trailing_number_is_not_checked(tmp_path):
    c = _comp("acme-lib", files=["/usr/lib/libacme.so.1"])
    _run(tmp_path, [c], {"acme-lib": ENTRY})
    assert c.version == "1:2.3.4-1+b1"


def test_no_changelog_no_change():
    c = _comp("acme-lib")
    fake = SimpleNamespace(view=_view([]), comps={"acme-lib": c})
    Composer._debian_changelog_versions(fake)
    assert c.version is None
