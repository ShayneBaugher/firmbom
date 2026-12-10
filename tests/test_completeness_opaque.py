"""An image with a large block of encrypted-looking data is not reported as complete."""

from __future__ import annotations

import os
from pathlib import Path

from firmbom.scan import completeness_detail, scan


def test_large_opaque_block_makes_the_scan_incomplete(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "fw.enc").write_bytes(os.urandom(2 << 20))
    res = scan(root, tmp_path / "w", isolate=False)
    c = completeness_detail(res)
    assert c["probably_encrypted_or_compressed_bytes"] >= 1 << 20
    assert c["complete"] is False


def test_clean_text_image_is_complete(tmp_path: Path):
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "hostname").write_text("box\n")
    assert completeness_detail(scan(root, tmp_path / "w", isolate=False))["complete"] is True
