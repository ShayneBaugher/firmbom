"""Known-file hashes several releases of one package install: the image's files of that package decide the release
(what they all record in common), else the candidate releases and their range are recorded and no version is given.
Names are invented (Acme)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from firmbom.knowledge import known_files
from firmbom.scan import scan
from firmbom.vulns.match import needs_version, subjects_from_components

from test_build_paths import _tar

ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\xb7\x00" + bytes(44)      # aarch64
ELF_X86 = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00" + bytes(44)  # x86-64
SHARED = ELF + b"\x00acme shared helper\x00" + bytes(600)
UNIQ = ELF + b"\x00acme unique helper\x00" + bytes(600)
UNIQ_B = ELF + b"\x00acme second helper\x00" + bytes(600)
OTHER_ARCH = ELF_X86 + b"\x00acme shared helper\x00" + bytes(600)
SHA = hashlib.sha256(SHARED).hexdigest()


def _rec(version: str, file: str, name: str = "acme-lib", src: str = "acme") -> dict:
    return {"name": name, "version": version, "type": "deb", "source": src, "file": file}


def _db(*entries) -> dict:
    """entries: (sha256, record)."""
    db = known_files.empty()
    for sha, rec in entries:
        known_files._add(db["files"], sha, rec, rec["file"])
    return db


def _scan(tmp_path: Path, work: str, files: dict[str, bytes], db: dict):
    img = tmp_path / f"{work}.tar"
    _tar(img, files)
    return scan(img, tmp_path / work, isolate=False, known_files=db)


def _lib(r):
    got = [c for c in r.components if c.name == "acme-lib"]
    assert len(got) == 1, [(c.name, c.version) for c in r.components]
    return got[0]


def test_a_file_shared_by_three_releases_alone_names_no_version(tmp_path: Path):
    db = _db(*[(SHA, _rec(v, "libshared.so.1")) for v in ("1.0", "2.0", "3.0")])
    c = _lib(_scan(tmp_path, "w1", {"/usr/lib/libshared.so.1": SHARED}, db))
    assert c.version is None
    assert c.properties["firmbom:version_candidates"] == "1.0, 2.0, 3.0"
    assert c.properties["firmbom:version_range"] == "1.0 – 3.0"
    assert c.properties["firmbom:possible_versions"] == "1.0, 2.0, 3.0"
    assert c.properties["firmbom:version_basis"] and "other files" not in c.properties["firmbom:version_basis"]
    assert "firmbom:version_note" not in c.properties


def test_same_file_plus_a_file_unique_to_release_two_names_two(tmp_path: Path):
    db = _db(*[(SHA, _rec(v, "libshared.so.1")) for v in ("1.0", "2.0", "3.0")],
             (hashlib.sha256(UNIQ).hexdigest(), _rec("2.0", "libunique.so.1")))
    c = _lib(_scan(tmp_path, "w2", {"/usr/lib/libshared.so.1": SHARED, "/usr/lib/libunique.so.1": UNIQ}, db))
    assert c.version == "2.0"
    assert c.properties["firmbom:version_basis"] == known_files.OTHER_FILES_BASIS
    assert "firmbom:version_candidates" not in c.properties


def test_two_files_whose_alternatives_intersect_in_one_release_name_it(tmp_path: Path):
    db = _db((SHA, _rec("1.0", "libshared.so.1")), (SHA, _rec("2.0", "libshared.so.1")),
             (hashlib.sha256(UNIQ).hexdigest(), _rec("2.0", "libunique.so.1")),
             (hashlib.sha256(UNIQ).hexdigest(), _rec("3.0", "libunique.so.1")))
    # no record is unique to a release: the two sets {1.0, 2.0} and {2.0, 3.0} share only 2.0
    c = _lib(_scan(tmp_path, "w3", {"/usr/lib/libshared.so.1": SHARED, "/usr/lib/libunique.so.1": UNIQ}, db))
    assert c.version == "2.0" and c.properties["firmbom:version_basis"] == known_files.OTHER_FILES_BASIS


def test_two_files_with_no_release_in_common_name_none_and_say_so(tmp_path: Path):
    db = _db((SHA, _rec("1.0", "libshared.so.1")), (SHA, _rec("2.0", "libshared.so.1")),
             (hashlib.sha256(UNIQ).hexdigest(), _rec("3.0", "libunique.so.1")),
             (hashlib.sha256(UNIQ).hexdigest(), _rec("4.0", "libunique.so.1")))
    c = _lib(_scan(tmp_path, "w4", {"/usr/lib/libshared.so.1": SHARED, "/usr/lib/libunique.so.1": UNIQ}, db))
    assert c.version is None
    assert c.properties["firmbom:version_candidates"] == "1.0, 2.0, 3.0, 4.0"
    assert c.properties["firmbom:version_range"] == "1.0 – 4.0"
    assert c.properties["firmbom:version_note"] == known_files.NONE_IN_COMMON


def test_mixed_architectures_are_not_intersected(tmp_path: Path):
    """The database keeps no architecture: the image's own ELF machine type splits the package's files, so an
    aarch64 file's releases are not cut down by an x86-64 file's."""
    x86_sha = hashlib.sha256(OTHER_ARCH).hexdigest()
    db = _db((SHA, _rec("1.0", "libshared.so.1")), (SHA, _rec("2.0", "libshared.so.1")),
             (x86_sha, _rec("2.0", "libother.so.1")), (x86_sha, _rec("3.0", "libother.so.1")))
    c = _lib(_scan(tmp_path, "w5", {"/usr/lib/libshared.so.1": SHARED, "/usr/lib/libother.so.1": OTHER_ARCH}, db))
    assert c.version is None
    assert c.properties["firmbom:version_candidates"] == "1.0, 2.0, 3.0"
    assert c.properties["firmbom:version_note"] == known_files.MIXED_ARCH


def test_candidates_are_ordered_by_the_distribution_version_order(tmp_path: Path):
    db = _db(*[(SHA, _rec(v, "libshared.so.1")) for v in ("1.10-1", "1.2-1", "1.9-1")])
    c = _lib(_scan(tmp_path, "w6", {"/usr/lib/libshared.so.1": SHARED}, db))
    assert c.properties["firmbom:version_candidates"] == "1.2-1, 1.9-1, 1.10-1"  # dpkg order, not text order
    assert c.properties["firmbom:version_range"] == "1.2-1 – 1.10-1"


def test_candidate_releases_flow_into_needs_version(tmp_path: Path):
    db = _db(*[(SHA, _rec(v, "libshared.so.1")) for v in ("1.0", "2.0", "3.0")])
    r = _scan(tmp_path, "w7", {"/usr/lib/libshared.so.1": SHARED}, db)
    subs, _ = subjects_from_components(r.components)
    rows = needs_version(s for s in subs if s.name == "acme-lib")
    assert len(rows) == 1 and rows[0]["candidate_versions"] == ["1.0", "2.0", "3.0"]
    assert "candidates" in rows[0]["decided_by"]


def test_the_result_does_not_depend_on_database_or_file_order(tmp_path: Path):
    a = _db((SHA, _rec("1.0", "libshared.so.1")), (SHA, _rec("2.0", "libshared.so.1")),
            (hashlib.sha256(UNIQ).hexdigest(), _rec("2.0", "libunique.so.1")))
    b = _db((SHA, _rec("2.0", "libshared.so.1")), (SHA, _rec("3.0", "libshared.so.1")))
    files = {"/usr/lib/libshared.so.1": SHARED, "/usr/lib/libunique.so.1": UNIQ}
    one = known_files.merge(known_files.merge(known_files.empty(), a), b)
    two = known_files.merge(known_files.merge(known_files.empty(), b), a)
    assert one == two
    forward = _scan(tmp_path, "w8", files, one)
    backward = _scan(tmp_path, "w9", dict(reversed(list(files.items()))), two)

    def view(r):
        return sorted((c.name, c.version, sorted(c.properties.items())) for c in r.components
                      if c.properties.get("firmbom:identity_basis") == "known-file hash")

    assert view(forward) == view(backward) and view(forward)
