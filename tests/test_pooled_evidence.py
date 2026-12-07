"""Independent detectors that agree on a release outweigh one that does not; a package database never changes."""

from __future__ import annotations

from firmbom.compose.compose import _Comp
from firmbom.model import Candidate, Evidence


def _ev(method, conf):
    return Evidence(method, "x", "p", "q", conf)


def _comp(owner=False, version="1.0", method="soname", conf=0.6):
    return _Comp(key=("k", "z"), name="z", version=version, type="library", origin="open-source", owner=owner,
                 evidence=[_ev(method, conf)])


def _seen(version, method, conf):
    return Candidate(name="z", version=version, evidence=[_ev(method, conf)])


def test_two_agreeing_detectors_beat_one_that_came_first():
    c = _comp(conf=0.6)
    c.absorb(_seen("2.0", "build-path", 0.65))
    assert c.version == "1.0" and c.conflicts == {"2.0"}
    c.absorb(_seen("2.0", "signature", 0.7))
    assert c.version == "2.0" and c.conflicts == {"1.0"}


def test_the_same_detector_seen_in_many_files_counts_once():
    c = _comp(conf=0.6)
    for _ in range(5):
        c.absorb(_seen("2.0", "build-path", 0.65))
    assert c.version == "1.0"


def test_a_package_database_version_is_never_replaced():
    c = _comp(owner=True, method="package-db", conf=0.6)
    c.absorb(_seen("2.0", "build-path", 0.9))
    c.absorb(_seen("2.0", "signature", 0.9))
    assert c.version == "1.0" and c.conflicts == {"2.0"}
