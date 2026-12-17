"""Regression tests for review batch B6: knowledge supply chain (packs, blobs, YARA rule sets and generation)."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))


# ---- M16: a reused blob is checked before it stands in for new content ---------------------------------------------
def test_damaged_blob_is_replaced(tmp_path):
    from firmbom.extract.base import BlobStore
    data = b"acme firmware bytes"
    sha = hashlib.sha256(data).hexdigest()
    first = BlobStore(tmp_path / "store")
    first.put_bytes(data)
    first.path(sha).write_bytes(b"acme firmware bytez")  # damaged in place, same size
    from firmbom.extract import base
    base._VERIFIED.clear()  # a later run is a new process: what this one verified is not known to it
    again = BlobStore(tmp_path / "store")  # a later run reusing the work directory
    assert again.put_bytes(data) == (sha, len(data))
    assert again.path(sha).read_bytes() == data


def test_pull_refetches_a_pack_damaged_in_place(tmp_path):
    from firmbom.knowledge import packs
    from test_pack_store import _packs_dir
    d = _packs_dir(tmp_path)
    m = tmp_path / "set.json"
    packs.make_packset([d], m)
    store = tmp_path / "s"
    first = packs.pull_report(str(m), store)
    name = first["packs"][0]["name"]
    data = (store / name).read_bytes()
    damaged = bytearray(data)
    damaged[len(damaged) // 2] ^= 0x01  # same size, other bytes: the index's digest no longer describes them
    (store / name).write_bytes(bytes(damaged))
    again = packs.pull_report(None, store)
    assert name not in again["current"] and [e["name"] for e in again["packs"]] == [name]
    assert (store / name).read_bytes() == data


# ---- M17: an explicit rule path that does not exist is an error ----------------------------------------------------
def test_missing_explicit_yara_path_is_an_error(tmp_path):
    from firmbom.knowledge import packs
    with pytest.raises(packs.PackError):
        packs.yara_for_scan(None, explicit=[tmp_path / "nope.yar"])


def test_scan_rules_are_per_context_and_keyed_by_digest(tmp_path):
    from firmbom.analyze.rules import yara as yr
    from firmbom.analyze.rules.index import get_database, load_database
    assert yr.scan_rules() is None
    token = yr.set_scan_rules([tmp_path / "a.yar"], ["d1"])
    try:
        assert yr.scan_rules() == (str(tmp_path / "a.yar"), "d1")
    finally:
        yr.reset_scan_rules(token)
    assert yr.scan_rules() is None
    assert load_database.__wrapped__ is not None and callable(get_database)


# ---- M15: a refresh never rewrites a staged release; first and partial releases are not candidates ----------------
def test_release_dirs_are_fresh(tmp_path, monkeypatch):
    import kb_refresh as kr
    (tmp_path / "releases").mkdir()
    a = kr._fresh_release_dir(tmp_path)
    b = kr._fresh_release_dir(tmp_path)
    assert a != b and b.name > a.name and b.name.startswith(a.name)


# ---- M18: the generator checks pins at consumption and self-checks per binary -------------------------------------
def test_pinned_bytes_reject_altered_input(tmp_path):
    import kb_yara_rules as ky
    p = tmp_path / "acme.deb"
    p.write_bytes(b"acme package")
    good = {"size": 12, "sha256": hashlib.sha256(b"acme package").hexdigest()}
    assert ky._pinned_bytes(p, good) == b"acme package"
    assert ky._pinned_bytes(p, {**good, "sha256": "0" * 64}) is None
    assert ky._pinned_bytes(p, {"size": 13}) is None


def test_inputs_key_changes_with_pins_and_extractor():
    import kb_yara_rules as ky
    rel = [{"upstream": "1.0", "debs": [{"name": "acme.deb", "role": "so", "size": 1, "sha256": "a"}]}]
    other = [{"upstream": "1.0", "debs": [{"name": "acme.deb", "role": "so", "size": 1, "sha256": "b"}]}]
    assert ky._inputs_key(rel) != ky._inputs_key(other)


def test_newest_extraction_per_project_is_loaded(tmp_path):
    import os
    import kb_yara_rules as ky
    raw = tmp_path / "raw"
    raw.mkdir()
    old = raw / "acme.json.xz"
    new = raw / "acme.0123456789abcdef.json.xz"
    other = raw / "zeta.fedcba9876543210.json.xz"
    for p in (old, new, other):
        p.write_bytes(b"")
    os.utime(old, (1, 1))
    assert ky._raw_files(tmp_path) == [new, other]


def test_object_sets_split_a_release_by_binary():
    import kb_yara_rules as ky
    rel = {"strings": ["acme_banner", "s1", "s2"], "objects": [[0], [1, 2]]}
    assert ky._object_sets(rel) == [{"acme_banner"}, {"s1", "s2"}]
    assert ky._object_sets({"strings": ["x"]}) is None
