"""ScanConfig (pipeline/config.py) holds exactly scan's options, with the same defaults."""

import dataclasses
import inspect
from pathlib import Path

import pytest

from firmbom import scan as scan_mod
from firmbom.pipeline.config import ScanConfig


def _scan_options() -> dict[str, object]:
    sig = inspect.signature(scan_mod._scan)
    opts = {n: p.default for n, p in list(sig.parameters.items())[2:]}  # past input_path, workdir
    opts["yara_rules"] = None
    return opts


def test_fields_are_scans_options_with_the_same_defaults():
    fields = {f.name: f.default for f in dataclasses.fields(ScanConfig)}
    assert fields == _scan_options()


def test_scan_signature_offers_config():
    assert "config" in inspect.signature(scan_mod.scan).parameters


def test_config_and_keywords_are_not_mixed(tmp_path: Path):
    with pytest.raises(TypeError):
        scan_mod.scan(tmp_path, tmp_path / "w", config=ScanConfig(), isolate=False)


def test_config_passes_its_options(monkeypatch, tmp_path: Path):
    expected = set(_scan_options()) - {"yara_rules"}
    seen = {}

    def fake(input_path, workdir, *args, **kw):
        seen.update(kw)
        raise RuntimeError("stop")

    monkeypatch.setattr(scan_mod, "_scan", fake)
    cfg = ScanConfig(isolate=False, deep_extract=True, no_packs=True)
    with pytest.raises(RuntimeError):
        scan_mod.scan(tmp_path, tmp_path / "w", config=cfg)
    assert seen["isolate"] is False and seen["deep_extract"] is True and seen["no_packs"] is True
    assert "yara_rules" not in seen and set(seen) == expected
