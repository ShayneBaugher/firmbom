"""A release backed by clearly stronger evidence replaces a weaker one; a package database's never gives way."""

from __future__ import annotations

from firmbom.compose.compose import _Comp
from firmbom.model import Candidate, Evidence


def _cand(version, conf, method="x"):
    return Candidate(name="foo", version=version, evidence=[Evidence(method, "d", None, None, conf)])


def _comp(version, conf, owner=False):
    c = _Comp(key=("k", "v"), name="foo", version=version, type="library", origin="open-source", owner=owner)
    c.evidence.append(Evidence("first", "d", None, None, conf))
    return c


def test_stronger_evidence_wins_and_the_loser_is_a_conflict():
    c = _comp("1.0", 0.4)
    c.absorb(_cand("2.0", 0.85))
    assert c.version == "2.0" and c.conflicts == {"1.0"}


def test_similar_strength_keeps_the_first():
    c = _comp("1.0", 0.7)
    c.absorb(_cand("2.0", 0.85))
    assert c.version == "1.0" and c.conflicts == {"2.0"}


def test_package_database_version_never_replaced():
    c = _comp("1.0", 0.4, owner=True)
    c.absorb(_cand("2.0", 0.95))
    assert c.version == "1.0" and c.conflicts == {"2.0"}
