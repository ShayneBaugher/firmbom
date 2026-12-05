"""Unexplained bytes that look encrypted are said to be: a scan of them found nothing because it could not."""

from __future__ import annotations

import os
from pathlib import Path

from firmbom.extract.engine import Extractor, shannon_entropy
from firmbom.scan import scan


def test_entropy_values():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"A" * 1000) == 0.0
    assert shannon_entropy(os.urandom(1 << 16)) > 7.9
    assert shannon_entropy(b"hello world, this is plain text " * 200) < 5


def test_encrypted_looking_gap_is_reported(tmp_path: Path):
    img = tmp_path / "fw.bin"
    # a recognised gzip, then 64 KiB of noise nothing can explain
    import gzip
    img.write_bytes(b"VENDOR\x00" * 4 + gzip.compress(b"etc/hostname box\n" * 200) + os.urandom(1 << 16))
    res = scan(img, tmp_path / "w", isolate=False)
    assert res.coverage["unexplained_high_entropy_bytes"] >= 60000
    assert res.coverage["unexplained_high_entropy_bytes"] <= res.coverage["unexplained_bytes"]
