"""Regression tests for silent-loss fixes: repack suffixes in upstream versions, failed carves reported."""

from __future__ import annotations

import gzip
import json
import struct

from firmbom.compose.compose import upstream_version
from firmbom.extract.engine import ExtractionFailed


def test_upstream_version_repack_markers():
    assert upstream_version("2.58.0+dfsg-1") == "2.58.0"
    assert upstream_version("1.2.3+ds2-1") == "1.2.3"
    assert upstream_version("1:9.18.24+dfsg1-1") == "9.18.24"
    assert upstream_version("2.9.14+dfsg-1.3~deb12u1") == "2.9.14"
    assert upstream_version("1.0.2k-fips") == "1.0.2k"
    # unchanged forms
    assert upstream_version("1.28.4-2") == "1.28.4"
    assert upstream_version("9.6p1-r0") == "9.6p1"


def test_extraction_failed_weak_flag():
    assert ExtractionFailed("x").weak is False
    assert ExtractionFailed("x", weak=True).weak is True
    assert str(ExtractionFailed("boom")) == "boom"
