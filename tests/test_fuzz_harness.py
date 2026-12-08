"""bench/fuzz.py: the harness finds planted defects in a toy handler, and its oracles classify correctly."""

from __future__ import annotations

import json
import random
from types import SimpleNamespace

import pytest

from bench import fuzz
from firmbom.extract.base import LimitExceeded, NotThisFormat


def _entry(rel, kind="file", target=None):
    return SimpleNamespace(rel=rel, kind=kind, target=target)


def test_classify_expected_untyped_and_memory():
    assert fuzz.classify(NotThisFormat("x")) == "expected"
    assert fuzz.classify(LimitExceeded("x", budget="max_total_bytes", limit=1)) == "expected"
    assert fuzz.classify(ValueError("bad length")) == "expected"
    assert fuzz.classify(EOFError()) == "expected"
    assert fuzz.classify(OSError("bz2 data error")) == "expected"
    assert fuzz.classify(IndexError("x")) == "untyped"
    assert fuzz.classify(RecursionError("x")) == "untyped"
    # UnicodeError is a ValueError, yet the handler contract does not allow it: untyped
    assert fuzz.classify(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")) == "untyped"
    assert fuzz.classify(MemoryError()) == "memory"


def test_path_oracle_flags_unsafe_entries_and_escaping_symlinks():
    bad = [_entry("/etc/passwd"), _entry("a\\..\\x"), _entry("a/\x00b"),
           _entry("l", "symlink", "../../../etc/shadow"), _entry("d/l2", "symlink", "/etc/passwd")]
    rules = [r for r, _ in fuzz.path_problems(bad, is_filesystem=False)]
    assert rules.count("entry-path") == 3
    assert rules.count("symlink-escape") == 2
    # a colon is a legal POSIX name character; entry names are logical paths, never created on disk
    ok = [_entry("a/b.txt"), _entry("n:x"), _entry("C:/x"), _entry("a/link", "symlink", "b.txt"),
          _entry("a/up", "symlink", "../a/b.txt")]
    assert list(fuzz.path_problems(ok, is_filesystem=False)) == []
    # on a filesystem an absolute link is inside the image, and ".." is clamped by the kernel at its root
    assert list(fuzz.path_problems([_entry("bin/sh", "symlink", "/bin/busybox"),
                                    _entry("x", "symlink", "../../y")], is_filesystem=True)) == []


def test_mutants_are_bounded_and_reproducible():
    pool = [b"TOY\x00\x00\x00" * 4]
    a = [fuzz.mutate(random.Random(7), b"TOY\x00\x00\x00hello", pool) for _ in range(50)]
    b = [fuzz.mutate(random.Random(7), b"TOY\x00\x00\x00hello", pool) for _ in range(50)]
    assert a == b
    assert all(len(x) <= fuzz.MAX_INPUT for x in a)
    assert fuzz.mutate(random.Random(1), b"", []) is not None  # an empty parent is valid


def test_toy_campaign_finds_planted_untyped_error_and_hang(tmp_path):
    s = fuzz.campaign("bench.fuzz_selftest:ToyIndexError", seconds=40, seed=1, out_root=tmp_path,
                      hang_seconds=2.0, stop_when=("untyped", "hang"))
    assert {"untyped", "hang"} <= set(s["findings_by_kind"]), s
    assert s["elapsed_s"] < 40
    assert s["edges"] > 0 and s["queue_size"] >= 1
    found = {}
    for p in (tmp_path / "toy-selftest" / "findings").glob("*.json"):
        rec = json.loads(p.read_text(encoding="utf-8"))
        found[rec["kind"]] = rec
    assert found["untyped"]["exception"] == "IndexError"
    assert found["untyped"]["frame"].startswith("bench/fuzz_selftest.py:")
    assert found["hang"]["frame"].startswith("bench/fuzz_selftest.py:")


def test_unknown_handler_is_rejected_before_any_child_starts(tmp_path):
    with pytest.raises(KeyError):
        fuzz.campaign("no-such-handler", seconds=1, seed=1, out_root=tmp_path)
