"""FIRMBOM_BENCH_NO_BASELINES=1: the A and F scorers make no docker call and save the baselines as null.

Run from the repository root with pytest.
"""

import subprocess

import pytest

from bench.scorers import A, F


def _no_subprocess(*args, **kwargs):
    raise AssertionError(f"a subprocess was started: {args[0] if args else kwargs.get('args')}")


@pytest.fixture
def captured(monkeypatch):
    saved = {}

    def save_result(split, commit, name, metrics, detail):
        saved[name] = (metrics, detail)

    monkeypatch.setattr(A.scorecard, "save_result", save_result)
    monkeypatch.setattr(A, "_items", lambda split: [])
    monkeypatch.setattr(F, "_items", lambda split: [])
    # no docker, no subprocess at all on the baseline-free path
    monkeypatch.setattr(subprocess, "run", _no_subprocess)
    return saved


def test_switch_is_read_at_call_time(monkeypatch):
    monkeypatch.delenv("FIRMBOM_BENCH_NO_BASELINES", raising=False)
    assert A.no_baselines() is False
    monkeypatch.setenv("FIRMBOM_BENCH_NO_BASELINES", "1")
    assert A.no_baselines() is True
    monkeypatch.setenv("FIRMBOM_BENCH_NO_BASELINES", "0")
    assert A.no_baselines() is False


def test_f_score_makes_no_docker_call_and_nulls_baselines(monkeypatch, captured):
    monkeypatch.setenv("FIRMBOM_BENCH_NO_BASELINES", "1")

    def no_baseline_run(*args, **kwargs):
        raise AssertionError("a baseline was run")

    monkeypatch.setattr(F, "_baseline_key", no_baseline_run)
    monkeypatch.setattr(F, "_run_grype_trivy", no_baseline_run)
    metrics = F.score("tuning", "testcommit", tool="firmbom")
    assert metrics["F.margin_vs_best_open"] is None
    saved_metrics, detail = captured["F"]
    assert saved_metrics["F.margin_vs_best_open"] is None
    assert detail["baseline_runs"] == "not-run"
    assert set(detail["strict"]) == {"firmbom"}


def test_a_score_makes_no_docker_call_and_nulls_margin(monkeypatch, captured):
    monkeypatch.setenv("FIRMBOM_BENCH_NO_BASELINES", "1")

    def no_baseline_run(*args, **kwargs):
        raise AssertionError("a baseline was run")

    monkeypatch.setattr(A, "_run_baseline", no_baseline_run)
    metrics = A.score("tuning", "testcommit", tool="firmbom")
    assert metrics["A.recall_margin_vs_best_open"] is None
    saved_metrics, detail = captured["A"]
    assert saved_metrics["A.recall_margin_vs_best_open"] is None
    assert detail["best_baseline_recall"] is None


def test_a_score_item_baselines_off_records_null_with_note(monkeypatch, tmp_path):
    monkeypatch.setattr(A, "_run_baseline", _no_subprocess)
    monkeypatch.setattr(A.subprocess, "run", _no_subprocess)
    run = tmp_path / "item1"
    run.mkdir()
    (run / "scan.json").write_text("{}", encoding="utf-8")
    truth = tmp_path / "truth.json"
    truth.write_text('{"packages": [], "elf_file_count": 0}', encoding="utf-8")
    monkeypatch.setattr(A, "load_firmbom", lambda r: ([], {}))
    monkeypatch.setattr(A.ms, "load_scan", lambda r: {"components": []})
    monkeypatch.setattr(A.common, "runs_dir", lambda *a, **k: tmp_path)  # run = tmp_path / item
    detail = A.score_item("item1", tmp_path / "img.tar", truth, "testcommit", baselines=False)
    for tool in A.BASELINES:
        entry = detail[f"baseline_{tool}"]
        assert entry["ok"] is None and entry["recall"] is None
        assert entry["detail"] == "baselines not run"
