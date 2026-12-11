"""What the code-match detector records in a scan: a deterministic capability record (no timings, no absolute pack
paths), a deterministic sweep order under the executable budget, and the files not swept named in that record (not
as a scan error: the pass is supplementary, and its budget is always reached on a Linux root file system).

The view is a small fake (unique_leaf_files, blob_path) over relocatable ELF objects written by the pack-build test
helper; the pack is synthetic. No Docker, no network.
"""

from __future__ import annotations

import importlib.util
import json
import lzma
from pathlib import Path
from types import SimpleNamespace

import pytest

from firmbom.analyze import code_features as cf
from firmbom.analyze.detectors import code_match as cm

needs_capstone = pytest.mark.skipif(not cf.HAVE_CAPSTONE, reason="capstone is not installed")

_HELPER = Path(__file__).with_name("test_code_pack_build.py")
_spec = importlib.util.spec_from_file_location("_pack_build_helpers", _HELPER)
_helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_helpers)


class _View:
    def __init__(self, files: dict[str, bytes]):
        self._nodes = {}
        self._paths = {}
        for i, (path, data) in enumerate(files.items()):
            p = Path(path)
            p.write_bytes(data)
            node = SimpleNamespace(path=f"img/{path}", size=len(data), fmt="elf")
            self._nodes[f"sha{i}"] = [node]
            self._paths[id(node)] = p

    def unique_leaf_files(self):
        return self._nodes

    def blob_path(self, node):
        return self._paths[id(node)]


def _pack(tmp_path: Path) -> Path:
    doc = {"format": cm.FORMAT, "projects": [{"name": "Acme Widget", "cpe": "acme:widget", "license": "MIT",
                                              "supplier": "Acme", "releases": [{"version": "1.0.0", "functions": [
                                                  {"n": "widget_parse", "s": 64,
                                                   "v": [0x11110001, 0x22220002, 0x33330003, 0x44440004]}]}]}]}
    path = tmp_path / "acme-pack.json.xz"
    path.write_bytes(lzma.compress(json.dumps(doc).encode("utf-8")))
    return path


def _facts(pack: Path):
    return SimpleNamespace(optional_capabilities={}, timing={}, errors=[], code_packs=[pack])


@pytest.fixture()
def wide_open(monkeypatch):
    monkeypatch.setattr(cm, "_wanted", lambda node: True)
    monkeypatch.setattr(cm, "MIN_FILE", 1)
    monkeypatch.delenv(cm.PACK_ENV, raising=False)


@needs_capstone
def test_capability_record_is_identical_for_two_runs(tmp_path, wide_open):
    obj = _helpers._elf64_object(bytes.fromhex("48b8" "8967452301000000") + b"\xc3", "acme_parse")
    view = _View({str(tmp_path / "a.o"): obj})
    pack = _pack(tmp_path)
    f1, f2 = _facts(pack), _facts(pack)
    cm.detect_code_match(view, f1)
    cm.detect_code_match(view, f2)
    assert f1.optional_capabilities == f2.optional_capabilities
    record = json.dumps(f1.optional_capabilities, sort_keys=True)
    assert str(tmp_path) not in record  # no absolute path in the record
    assert "seconds" not in record  # timings go to the timing channel
    names = [p["name"] for p in f1.optional_capabilities["code_match"]["packs"]]
    assert "acme-pack.json.xz" in names  # by file name and content hash, never a path
    assert set(f1.timing["code_match"]) == {"seconds", "seconds_extract"}


@needs_capstone
def test_budget_names_unswept_files_in_the_record_not_as_an_error(tmp_path, wide_open, monkeypatch):
    small = _helpers._elf64_object(b"\xc3" * 8, "f_small")
    large = _helpers._elf64_object(b"\xc3" * 4096, "f_large")
    monkeypatch.setattr(cm, "SWEEP_BUDGET", 16)  # the small file fits, the large one does not
    view = _View({str(tmp_path / "small.o"): small, str(tmp_path / "large.o"): large})
    facts = _facts(_pack(tmp_path))
    cm.detect_code_match(view, facts)
    assert facts.errors == []  # a reached budget does not make the scan incomplete
    rec = facts.optional_capabilities["code_match"]
    assert rec["files"] == 1 and rec["not_swept"] == 1 and rec["not_swept_bytes"] == 4096
    assert [Path(p).name for p in rec["not_swept_first"]] == ["large.o"]


@needs_capstone
def test_sweep_order_is_smallest_first_whatever_the_dict_order(tmp_path, wide_open, monkeypatch):
    small = _helpers._elf64_object(b"\xc3" * 8, "f_small")
    large = _helpers._elf64_object(b"\xc3" * 4096, "f_large")
    monkeypatch.setattr(cm, "SWEEP_BUDGET", 16)
    a = _View({str(tmp_path / "large.o"): large, str(tmp_path / "small.o"): small})
    b = _View({str(tmp_path / "small.o"): small, str(tmp_path / "large.o"): large})
    fa, fb = _facts(_pack(tmp_path)), _facts(_pack(tmp_path))
    cm.detect_code_match(a, fa)
    cm.detect_code_match(b, fb)
    assert fa.errors == fb.errors
    assert fa.optional_capabilities == fb.optional_capabilities
