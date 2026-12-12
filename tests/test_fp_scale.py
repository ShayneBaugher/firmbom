"""Phase 3 matcher additions: source-only features, families, and the single-release fingerprint version.

The packs are synthetic (the invented "acme" projects of test_fingerprints) with the optional project fields
``src``, ``family`` and ``complete`` added after the build step.
"""

from __future__ import annotations

import json
import lzma
from pathlib import Path

from firmbom.analyze.detectors import fingerprints as fp

from test_fingerprints import CORE, COMMON, F1, F2, _feats, _Facts, _node, _View, _write_pack

SRC = [f"acmecodec source only message {i} about the bitstream" for i in range(12)]


def _doc(tmp_path: Path, **fields) -> Path:
    path = _write_pack(tmp_path, [{"name": "acmecodec", "releases": [
        ("1.0.0", CORE), ("1.1.0", CORE + F1), ("2.0.0", CORE + F1 + F2)]}])
    doc = json.loads(lzma.decompress(path.read_bytes()))
    doc["projects"][0].update(fields)
    path.write_bytes(lzma.compress(json.dumps(doc).encode(), format=lzma.FORMAT_XZ))
    return path


def _forms(tmp_path: Path, **fields):
    """The same pack as JSON and as a firmbom-fp/2 database (in a directory of its own: an open database is locked
    on Windows)."""
    d = tmp_path / f"forms{len(list(tmp_path.glob('forms*')))}"
    d.mkdir()
    path = _doc(d, **fields)
    fp.write_db_pack(json.loads(lzma.decompress(path.read_bytes())), d / "p.fp")
    return [fp.load_pack(path), fp.DbPack(d / "p.fp")]


def _run(pack, strings, monkeypatch):
    monkeypatch.setattr(fp, "_pack", lambda: pack)
    return fp.detect_fingerprints(_View(_node()), _Facts(strings))


def test_source_features_add_weight_and_never_penalise(tmp_path, monkeypatch):
    for pack in _forms(tmp_path, src=sorted(_feats(SRC))):
        assert pack.project(0).src == frozenset(_feats(SRC))
        # a 1.0.0 build that also carries source-only strings: no release is penalised for them
        (c,) = _run(pack, CORE + SRC + COMMON, monkeypatch)
        assert c.properties["firmbom:possible_versions"] == "1.0.0,1.1.0,2.0.0"
        (tmp_path / "plain").mkdir(exist_ok=True)
        (plain,) = _run(fp.load_pack(_doc(tmp_path / "plain")), CORE + COMMON, monkeypatch)
        assert float(c.properties["firmbom:fingerprint_score"]) > float(plain.properties["firmbom:fingerprint_score"])


def test_source_features_count_in_the_document_frequency(tmp_path):
    json_pack, db = _forms(tmp_path, src=sorted(_feats(SRC)))
    f = next(iter(_feats(SRC)))
    assert json_pack.lookup([f])[f][1] == (0,)
    assert db.lookup([f])[f][1] == (0,)


def test_complete_release_list_names_the_single_release(tmp_path, monkeypatch):
    for pack in _forms(tmp_path, complete=True, family="acme-codecs"):
        (c,) = _run(pack, CORE + F1 + F2 + COMMON, monkeypatch)
        assert c.version is None  # the detector leaves the version to compose (lowest tier)
        assert c.properties["firmbom:fingerprint_version"] == "2.0.0"
        assert c.properties["firmbom:fingerprint_family"] == "acme-codecs"


def test_incomplete_release_list_or_a_version_literal_withholds_it(tmp_path, monkeypatch):
    for pack in _forms(tmp_path, complete=False):
        (c,) = _run(pack, CORE + F1 + F2 + COMMON, monkeypatch)
        assert "firmbom:fingerprint_version" not in c.properties
    for pack in _forms(tmp_path, complete=True):
        # a literal naming another release: the two readings disagree, nothing is claimed
        (c,) = _run(pack, CORE + F1 + F2 + COMMON + ["3.1.4"], monkeypatch)
        assert "firmbom:fingerprint_version" not in c.properties and c.version is None
        # two releases survive: a range, not a version
        (c,) = _run(pack, CORE + F1 + COMMON, monkeypatch)
        assert "firmbom:fingerprint_version" not in c.properties


def test_threshold_overrides_for_tuning(monkeypatch):
    import pytest
    saved = {k: getattr(fp, k) for k in fp.TUNABLE}
    try:
        monkeypatch.setenv("FIRMBOM_FP_THRESHOLDS", '{"MIN_SCORE": 0.07, "MIN_FEATURES": 25}')
        assert fp._apply_threshold_overrides() == {"MIN_SCORE": 0.07, "MIN_FEATURES": 25}
        assert fp.MIN_SCORE == 0.07 and fp.MIN_FEATURES == 25 and isinstance(fp.MIN_FEATURES, int)
        monkeypatch.setenv("FIRMBOM_FP_THRESHOLDS", '{"MAX_STRING": 9}')
        with pytest.raises(ValueError):
            fp._apply_threshold_overrides()
    finally:
        for k, v in saved.items():
            setattr(fp, k, v)


def test_compose_uses_the_fingerprint_version_only_when_nothing_else_gave_one():
    from firmbom.compose import compose as cm

    class C:
        def __init__(self, version, props):
            self.version, self.properties = version, props

    loose = C(None, {"firmbom:fingerprint_version": "2.0.0", "firmbom:possible_versions": "2.0.0"})
    stated = C("1.9.0", {"firmbom:fingerprint_version": "2.0.0", "firmbom:possible_versions": "2.0.0"})
    stale = C(None, {"firmbom:fingerprint_version": "2.0.0", "firmbom:possible_versions": "1.1.0,2.0.1"})
    cm._fingerprint_versions([loose, stated, stale])
    assert loose.version == "2.0.0" and loose.properties["firmbom:version_basis"] == "fingerprint-single-release"
    assert stated.version == "1.9.0"
    assert stale.version is None
