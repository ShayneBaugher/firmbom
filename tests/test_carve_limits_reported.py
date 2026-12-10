"""A carve scan that stops early says so; it used to be silent."""

from __future__ import annotations

import os
from pathlib import Path

from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor


def test_carve_scan_cap_is_reported(tmp_path: Path):
    img = tmp_path / "blob.bin"
    img.write_bytes(os.urandom(300_000))
    limits = Limits()
    limits.max_carve_scan_bytes = 100_000
    tree = Extractor(tmp_path / "w", limits=limits).scan(img)
    assert any("carve scan covers the first 100000 of 300000 bytes" in s for s in tree.stats.limits_hit), \
        tree.stats.limits_hit
