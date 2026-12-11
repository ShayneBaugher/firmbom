"""FIRMBOM_BENCH_PACK_DIR: a bench scan uses the named pack store; without it the scan gets --no-packs and the run
records "no packs"."""

import json
import subprocess
from pathlib import Path

import pytest

from bench import common


@pytest.fixture
def ran(monkeypatch, tmp_path):
    cmds = []

    class Done:
        returncode = 0
        stderr = ""

    def fake_run(cmd, **kwargs):
        cmds.append(cmd)
        return Done()

    monkeypatch.setattr(subprocess, "run", fake_run)
    return cmds


def test_no_env_means_no_packs(monkeypatch, ran, tmp_path):
    monkeypatch.delenv(common.PACK_DIR_ENV, raising=False)
    assert common.pack_args() == (["--no-packs"], "no packs")
    out = tmp_path / "run"
    common.run_firmbom(tmp_path / "img.tar", out, [])
    assert ran[0][-1] == "--no-packs"
    assert json.loads((out / "run.json").read_text(encoding="utf-8"))["packs"] == "no packs"


def test_env_names_the_store(monkeypatch, ran, tmp_path):
    store = tmp_path / "store-20261211"
    monkeypatch.setenv(common.PACK_DIR_ENV, str(store))
    assert common.pack_args() == (["--pack-dir", str(store)], str(store))
    out = tmp_path / "run"
    common.run_firmbom(tmp_path / "img.tar", out, ["--known-files", "x.json"])
    assert ran[0][-2:] == ["--pack-dir", str(store)]
    assert "--no-packs" not in ran[0]
    assert json.loads((out / "run.json").read_text(encoding="utf-8"))["packs"] == str(store)
    assert Path(store).name == "store-20261211"
