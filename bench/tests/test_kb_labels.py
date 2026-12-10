"""Knowledge-base runs are filed apart from plain runs (bench/README.md rule 4; Phase 0 and 3c of the plan)."""

from __future__ import annotations

from bench import common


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
