"""Unit tests for the corpus G matcher (bench/scorers/_g_match.py). Hand-made cases, no firmbom."""

from __future__ import annotations

import pytest

from bench.scorers._g_match import aggregate, choose_prefix, map_truth, normalize, score_item


def _truth(files=(), symlinks=(), dirs=()):
    return {"files": [{"path": p, "size": s, "sha256": h} for p, s, h in files],
            "symlinks": [{"path": p, "target": t} for p, t in symlinks],
            "directories": list(dirs)}


def test_prefix_single_container():
    virt = ["image.tar/a/b", "image.tar/c", "image.tar/a"]
    assert choose_prefix(virt, {"a/b", "c", "a"}) == "image.tar"


def test_prefix_ambiguous_suffix_does_not_win():
    # truth has 'b' and 'a/b'; 'a/b' lives under image.tar and 'b' too. The shorter common root wins by count.
    virt = ["image.tar/a/b", "image.tar/b"]
    assert choose_prefix(virt, {"a/b", "b"}) == "image.tar"


def test_prefix_nested_containers():
    base = "image.gpt/p1/@0x40.uimage/squashfs-root"
    virt = [f"{base}/bin/x", f"{base}/etc/y", f"{base}/z"]
    assert choose_prefix(virt, {"bin/x", "etc/y", "z"}) == base


def test_prefix_none_when_paths_are_tree_paths():
    assert choose_prefix(["bin/x", "etc/y"], {"bin/x", "etc/y"}) == ""


def test_prefix_empty_when_nothing_matches():
    assert choose_prefix(["junk/1", "junk/2"], {"bin/x"}) == ""


def test_map_truth_and_normalize():
    assert map_truth("image.tar", "a/b") == "image.tar/a/b"
    assert map_truth("", "a/b") == "a/b"
    assert normalize("./a/b/") == "a/b"
    assert normalize("/a/b") == "a/b"


def test_score_item_identical_and_missing_and_wrong():
    t = _truth(files=[("a", 3, "h1"), ("d/b", 4, "h2"), ("c", 1, "h3")],
               symlinks=[("l", "a")], dirs=["d"])
    rows = [
        {"path": "image.x/a", "kind": "file", "sha256": "h1", "size": 3},
        {"path": "image.x/d/b", "kind": "file", "sha256": "WRONG", "size": 4},
        # c missing
        {"path": "image.x/l", "kind": "symlink", "link_target": "a"},
        {"path": "image.x/d", "kind": "dir"},
        {"path": "image.x/extra", "kind": "file", "sha256": "zz", "size": 1},
        {"path": "image.x", "kind": "file", "sha256": "root", "size": 0},
    ]
    r = score_item(t, rows)
    assert r["prefix"] == "image.x"
    assert r["truth_files"] == 3
    assert r["found"] == 2
    assert r["identical"] == 1
    assert r["symlinks_preserved"] == 1
    assert r["dirs_found"] == 1
    assert r["extra_files"] == 1          # 'extra' only; the container file itself is not an extra
    assert r["missing_examples"] == ["c"]
    assert r["wrong_content_examples"] == ["d/b"]


def test_score_item_symlink_target_must_match():
    t = _truth(symlinks=[("l", "a")])
    rows = [{"path": "x/l", "kind": "symlink", "link_target": "other"}, {"path": "x/a", "kind": "file",
                                                                         "sha256": "h", "size": 1}]
    r = score_item(t, rows)
    assert r["symlinks_preserved"] == 0


def test_score_item_file_as_symlink_is_not_found():
    t = _truth(files=[("a", 1, "h")])
    rows = [{"path": "x/a", "kind": "symlink", "link_target": "b"}]
    r = score_item(t, rows)
    assert r["found"] == 0 and r["identical"] == 0


def test_size_mismatch_is_not_identical():
    t = _truth(files=[("a", 5, "h")])
    rows = [{"path": "x/a", "kind": "file", "sha256": "h", "size": 4}]
    assert score_item(t, rows)["identical"] == 0


def test_aggregate_mean_over_formats_not_pooled():
    per = {}
    fmts = {}
    for i in range(10):
        per[f"a-{i}"] = {"truth_files": 10, "found": 10, "identical": 0, "truth_symlinks": 0,
                         "symlinks_preserved": 0, "truth_dirs": 0, "dirs_found": 0, "extra_files": 0,
                         "extra_symlinks": 0}
        fmts[f"a-{i}"] = "A"
    per["b-0"] = {"truth_files": 10, "found": 10, "identical": 10, "truth_symlinks": 0,
                  "symlinks_preserved": 0, "truth_dirs": 0, "dirs_found": 0, "extra_files": 0,
                  "extra_symlinks": 0}
    fmts["b-0"] = "B"
    agg = aggregate(per, fmts)
    assert agg["per_format"]["A"]["content_identical"] == 0.0
    assert agg["per_format"]["B"]["content_identical"] == 1.0
    assert agg["content_identical"] == pytest.approx(0.5)
    assert agg["file_completeness"] == pytest.approx(1.0)


def test_aggregate_empty_format_gives_none():
    per = {"x": {"truth_files": 0, "found": 0, "identical": 0, "truth_symlinks": 0, "symlinks_preserved": 0,
                 "truth_dirs": 0, "dirs_found": 0, "extra_files": 0, "extra_symlinks": 0}}
    agg = aggregate(per, {"x": "F"})
    assert agg["content_identical"] is None
