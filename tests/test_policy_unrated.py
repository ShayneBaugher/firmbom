"""--fail-on-unrated: a finding without a severity fails the gate when asked; --fail-on alone ignores it."""

from __future__ import annotations

import argparse

from firmbom.cli import _policy


def _ns(**kw):
    return argparse.Namespace(**{"fail_on": None, "fail_on_kev": False, "fail_on_unrated": False, **kw})


def test_unrated_finding_is_ignored_by_a_severity_floor_but_not_by_fail_on_unrated():
    findings = [{"id": "GHSA-xxxx-yyyy-zzzz", "severity": None}, {"id": "CVE-2099-1", "severity": "low"}]
    assert _policy(_ns(fail_on="high"), findings) == 0
    assert _policy(_ns(fail_on_unrated=True), findings) == 3
    assert _policy(_ns(), findings) == 0
