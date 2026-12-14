"""The signature rules pass tools/rules_check.py: schema, unique ids, compiling regexes, known references."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import rules_check  # noqa: E402


def test_signature_rules_are_clean():
    pytest.importorskip("jsonschema")
    import json
    entries = json.loads(rules_check.RULES.read_text(encoding="utf-8"))
    assert rules_check.check(entries) == []


def test_rules_check_finds_the_problems_it_names():
    pytest.importorskip("jsonschema")
    entries = [
        {"id": "a", "name": "a", "license": "MIT", "origin": "open-source", "type": "library", "category": "x",
         "purl_type": "generic", "patterns": ["("], "variant_of": ["nope"]},
        {"id": "a", "name": "a2", "license": "MIT", "origin": "open-source", "type": "library", "category": "x",
         "purl_type": "generic", "surprise": True},
    ]
    found = "\n".join(rules_check.check(entries))
    assert "duplicate id" in found
    assert "does not compile" in found
    assert "unknown id 'nope'" in found
    assert "surprise" in found  # an unknown field fails the schema
