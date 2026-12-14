"""Phase 6: the regression check of a knowledge-base release (no bench run: the comparison and staging only)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import kb_refresh as kr  # noqa: E402


def test_regressions_follow_each_metric_direction():
    dirs = {"A.recall": "up", "A.wrong_rate": "down", "A.other": "up"}
    old = {"A.recall": 0.80, "A.wrong_rate": 0.02, "A.other": 0.5}
    assert kr.regressions(old, {"A.recall": 0.81, "A.wrong_rate": 0.01, "A.other": 0.5}, dirs) == []
    got = kr.regressions(old, {"A.recall": 0.79, "A.wrong_rate": 0.03}, dirs)
    assert [g["metric"] for g in got] == ["A.other", "A.recall", "A.wrong_rate"]  # a missing metric counts
    assert kr.regressions(old, {"A.recall": 0.795, "A.wrong_rate": 0.02, "A.other": 0.5}, dirs, tolerance=0.01) == []


def test_gated_metrics_come_from_the_thresholds():
    dirs = kr.gated_metrics()
    assert dirs and set(dirs.values()) <= {"up", "down"}


def test_last_json_reads_the_metrics_after_other_output():
    out = "scanning 3 items\n{\"x\": 1}\nmore\n{\n \"A.recall\": 0.9\n}\n"
    assert kr.last_json(out) == {"A.recall": 0.9}


def test_stage_and_first_release_check(tmp_path, monkeypatch):
    from firmbom.knowledge import known_files as kf
    from firmbom.knowledge import kbpack
    db = kf.empty()
    kf._add(db["files"], "a" * 64, {"name": "x", "version": "1", "type": "deb"}, "usr/bin/x")
    kf.save(tmp_path / "db.json", db)
    (tmp_path / "packs").mkdir()
    kbpack.convert([tmp_path / "db.json"], tmp_path / "packs" / "one.kb")
    rel = kr.stage(tmp_path, None, "")
    doc = json.loads((rel / "release.json").read_text())
    assert doc["packs"]["one.kb"]["rows"]["files"] == 1 and doc["manifest"]["packs"] == 1
    assert (rel / "manifest.json").exists()
    assert doc["sha256"]["one.kb"] and doc["build"] == {"partial": False}
    # nothing earlier to compare with: not a candidate until accepted by hand
    assert kr.check(tmp_path, rel, ["A"], 0.0, None) is False
    assert kr.check(tmp_path, rel, ["A"], 0.0, None, accept_first=True) is True
    # a same-day rebuild is a new release, never a rewrite of the staged one
    again = kr.stage(tmp_path, None, "", {"partial": True})
    assert again != rel and again.name > rel.name
    assert kr.check(tmp_path, again, ["A"], 0.0, None) is False  # partial build
    # a later release compares with it; the bench run is replaced here
    later = tmp_path / "releases" / "9999-01-01"
    later.mkdir()
    (later / "release.json").write_text("{}")
    scores = {str(again.name): {"A.recall": 0.9}, "9999-01-01": {"A.recall": 0.8}}
    monkeypatch.setattr(kr, "score", lambda c, packs, commit: scores[Path(packs[0]).parent.name] if packs
                        else scores["9999-01-01"])
    monkeypatch.setattr(kr, "gated_metrics", lambda: {"A.recall": "up"})
    assert kr.check(tmp_path, later, ["A"], 0.0, None) is False
    assert json.loads((later / "release.json").read_text())["check"]["regressions"][0]["metric"] == "A.recall"
