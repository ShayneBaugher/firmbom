"""Knowledge-base runs are filed apart from plain runs (bench/README.md rule 4; Phase 0 and 3c of the plan)."""

from __future__ import annotations

from bench import common


def test_compare_two_labels(tmp_path, monkeypatch):
    from bench import scorecard
    monkeypatch.setattr(scorecard, "data_root", lambda: tmp_path)
    th = __import__("json").loads(scorecard.THRESHOLDS.read_text(encoding="utf-8"))
    gated_up = next(m["id"] for area, ms in th.items() if not area.startswith("_") for m in ms if m["dir"] == "up")
    scorecard.save_result("tuning", "c1", "X", {gated_up: 0.5, "X.extra": 1})
    scorecard.save_result("tuning", "c1+kb-1", "X", {gated_up: 0.4, "X.new": 2})
    rows = {r["id"]: r for r in scorecard.compare("tuning", "c1", "c1+kb-1")}
    assert rows[gated_up]["better"] is False and abs(rows[gated_up]["delta"] + 0.1) < 1e-9
    assert rows["X.extra"]["c1+kb-1"] is None and rows["X.new"]["c1"] is None
    assert rows["X.extra"]["gated"] is False


def test_labels_name_the_packs_in_use(tmp_path, monkeypatch):
    monkeypatch.delenv("FIRMBOM_BENCH_KB", raising=False)
    monkeypatch.delenv("FIRMBOM_BENCH_FP", raising=False)
    assert common.with_kb("abc123") == "abc123"
    kb = tmp_path / "one.kb"
    kb.write_bytes(b"pack")
    fp = tmp_path / "big.fp"
    fp.write_bytes(b"fingerprints")
    monkeypatch.setenv("FIRMBOM_BENCH_FP", str(fp))
    only_fp = common.with_kb("abc123")
    assert only_fp.startswith("abc123+fp-") and "+kb-" not in only_fp
    monkeypatch.setenv("FIRMBOM_BENCH_KB", str(kb))
    both = common.with_kb("abc123")
    assert both.startswith("abc123+kb-") and "+fp-" in both
    assert common.with_kb(both) == both  # a label is not tagged twice
    fp.write_bytes(b"another pack")
    assert common.with_kb("abc123") != both  # the label follows the pack's content
