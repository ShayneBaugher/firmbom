"""Every evidence method the detectors emit maps to a CycloneDX identity technique (not "other")."""

from __future__ import annotations

import re
from pathlib import Path

from firmbom.output.cyclonedx import TECHNIQUE, technique

SRC = Path(__file__).resolve().parent.parent / "src" / "firmbom"
_METHOD = re.compile(r"""Evidence\(\s*(?:method=)?f?["']([a-z0-9_-]+)[:"']""")


def test_detector_methods_have_techniques():
    used = set()
    for p in list((SRC / "analyze" / "detectors").glob("*.py")) + [SRC / "compose" / "compose.py"]:
        used.update(_METHOD.findall(p.read_text(encoding="utf-8")))
    assert used, "no evidence methods found"
    missing = sorted(m for m in used if m not in TECHNIQUE)
    assert not missing, missing
    assert technique("java-classes:dex") == "binary-analysis"
    assert technique("package-metadata:pypi") == "manifest-analysis"
