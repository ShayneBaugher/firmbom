"""The rule engine (analyze/rules/) works from a rule set and strings alone: no image, no tree, no scan.

Invented project: "Acmezip".
"""

import json
from pathlib import Path

from firmbom.analyze.rules import index


def _db(tmp_path: Path, **extra) -> index.Database:
    entry = {"id": "acmezip", "name": "acmezip", "license": "MIT", "origin": "open-source",
             "patterns": [r"Acmezip v(?P<version>\d+\.\d+\.\d+)"], "anchors": ["Acmezip v"]}
    entry.update(extra)
    p = tmp_path / "rules.json"
    p.write_text(json.dumps([entry]), encoding="utf-8")
    return index.load_database(str(p))


def test_a_banner_gives_the_release(tmp_path):
    hits = _db(tmp_path).scan([(16, "Acmezip v2.4.1 (c) Acme"), (40, "unrelated text")])
    assert [(h.sig, h.version) for h in hits] == [("acmezip", "2.4.1")]


def test_no_banner_no_hit(tmp_path):
    assert _db(tmp_path).scan([(0, "Acmezap v2.4.1"), (9, "zip")]) == []


def test_a_bad_pattern_is_a_recorded_problem_not_a_crash(tmp_path):
    db = _db(tmp_path, near_patterns=["(unclosed"])
    assert any(p.get("pattern") == "(unclosed" for p in db.problems)
