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


def test_leave_release_out_hides_the_items_own_release(monkeypatch, ran, tmp_path):
    from firmbom.knowledge import packs as fp
    store = tmp_path / "store"
    store.mkdir()
    rows = []
    for name, ns, ver in [("acmeos-7-arm64.kb", "acmeos", "7"), ("acmeos-8-arm64.kb", "acmeos", "8"),
                          ("zenith-7-arm64.kb", "zenith", "7")]:
        (store / name).write_bytes(name.encode())
        rows.append({"name": name, "kind": "known-files", "version": "1", "sha256": "0" * 64, "size": len(name),
                     "distribution": {"namespace": ns, "version": ver}, "source": "local"})
    fp.write_index(store, rows)
    img_dir = tmp_path / "items" / "acmeos7-arm64"
    img_dir.mkdir(parents=True)
    (img_dir / "truth.json").write_text(json.dumps({"image": "acmeos:7.2", "packages": []}), encoding="utf-8")
    monkeypatch.setenv(common.PACK_DIR_ENV, str(store))
    monkeypatch.setenv(common.PACKS_MODE_ENV, "loo")
    monkeypatch.setattr(common, "data_root", lambda: tmp_path / "data")
    out = tmp_path / "runs" / "acmeos7-arm64"
    common.run_firmbom(img_dir / "rootfs.tar", out, [])
    used = Path(ran[0][-1])
    assert used != store and sorted(e["name"] for e in fp.read_index(used)) == ["acmeos-8-arm64.kb", "zenith-7-arm64.kb"]
    assert "acmeos-7-arm64.kb" in json.loads((out / "run.json").read_text(encoding="utf-8"))["packs"]
    assert common.item_distribution({"image": "registry.test/library/ubuntu:24.04"}) == ("ubuntu", "24.04")
