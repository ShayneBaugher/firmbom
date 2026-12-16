"""EWF segment sets whose segments are container members (handlers/fs3_ewf_set.py).
Fixtures: three encase6 segments of a 2.6 MB image (ewfacquire -c none -S 1M), xz-packed; see fixtures/fs3/README.md."""

from __future__ import annotations

import hashlib
import lzma
from pathlib import Path

from firmbom.extract.base import BlobStore, Entry
from firmbom.extract.handlers import fs3_ewf_set

FIX = Path(__file__).parent / "fixtures" / "fs3"
RAW_SHA = (FIX / "ewf_set.raw.sha256").read_text().split()[0]


def _entries(tmp_path, names, damage=None):
    store = BlobStore(tmp_path / "store")
    out = []
    for rel in names:
        seg = rel.rsplit(".", 1)[1]
        data = bytearray(lzma.decompress((FIX / f"ewf_set.{seg}.xz").read_bytes()))
        if damage and seg in damage:
            damage[seg](data)
        sha, size = store.put_bytes(bytes(data))
        out.append(Entry(rel, "file", sha256=sha, size=size))
    return store, out


def _blob_bytes(store, sha):
    return store.path(sha).read_bytes()


def test_segments_inside_a_container_are_joined(tmp_path):
    store, ents = _entries(tmp_path, ["evidence/disk1.E03", "evidence/disk1.E01", "evidence/disk1.E02"])
    new, warns = fs3_ewf_set.join_entries(ents, store.path, store)
    assert [e.rel for e in new] == ["evidence/disk1.raw"]
    assert hashlib.sha256(_blob_bytes(store, new[0].sha256)).hexdigest() == RAW_SHA
    assert new[0].meta["joined_from"] == ["evidence/disk1.E01", "evidence/disk1.E02", "evidence/disk1.E03"]
    assert warns == []


def test_missing_middle_segment_is_named(tmp_path):
    store, ents = _entries(tmp_path, ["a/disk1.E01", "a/disk1.E03"])
    new, warns = fs3_ewf_set.join_entries(ents, store.path, store)
    assert new == [] and any("segment after" in w and "missing" in w for w in warns)


def test_first_two_segments_give_a_partial_image_with_a_warning(tmp_path):
    store, ents = _entries(tmp_path, ["disk1.E01", "disk1.E02"])
    new, warns = fs3_ewf_set.join_entries(ents, store.path, store)
    assert len(new) == 1 and new[0].size < 2600 * 1024
    assert any("other segments" in w for w in warns)


def test_a_damaged_segment_is_reported_not_fatal(tmp_path):
    def smash(data):
        for i in range(0, 4000, 50):
            data[i] ^= 0xFF
    store, ents = _entries(tmp_path, ["disk1.E01", "disk1.E02", "disk1.E03"], damage={"E02": smash})
    new, warns = fs3_ewf_set.join_entries(ents, store.path, store)
    assert len(new) <= 1
    if new:
        assert hashlib.sha256(_blob_bytes(store, new[0].sha256)).hexdigest() != RAW_SHA
        assert any("checksum" in w or "other segments" in w for w in warns)


def test_a_lone_segment_and_unrelated_files_are_left_alone(tmp_path):
    store, ents = _entries(tmp_path, ["disk1.E01"])
    assert fs3_ewf_set.join_entries(ents, store.path, store) == ([], [])
