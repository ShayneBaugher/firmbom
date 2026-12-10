"""A large unrecognised high-entropy file inside an identified component is still reported as not analysed."""

from __future__ import annotations

import os
from pathlib import Path

from firmbom.scan import completeness_detail, scan


def test_big_noise_file_is_reported(tmp_path: Path):
    root = tmp_path / "root"
    (root / "boot").mkdir(parents=True)
    (root / "boot" / "payload.bin").write_bytes(os.urandom(3 << 20))
    (root / "etc").mkdir()
    (root / "etc" / "hostname").write_text("box\n")
    res = scan(root, tmp_path / "w", isolate=False)
    assert res.coverage["opaque_high_entropy_bytes"] >= 2 << 20
    assert completeness_detail(res)["probably_encrypted_or_compressed_bytes"] >= 2 << 20


def test_plain_text_is_not_opaque(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "notes.bin").write_bytes(b"plain text line of firmware notes\n" * 100_000)
    res = scan(root, tmp_path / "w", isolate=False)
    assert res.coverage["opaque_high_entropy_bytes"] == 0
