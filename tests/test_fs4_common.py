"""Helpers shared by the test_fs4_* modules (no tests here). Fixtures: tests/fixtures/fs4/README.md."""

from __future__ import annotations

import gzip
import hashlib
import tempfile
from pathlib import Path

from firmbom.extract.base import BlobStore, ExtractContext, LimitExceeded, Limits, NotThisFormat

FIX = Path(__file__).parent / "fixtures" / "fs4"


def load_image(name: str) -> bytes:
    return gzip.decompress((FIX / name).read_bytes())


def manifest(name: str) -> dict:
    man = {}
    for line in (FIX / name).read_text(encoding="utf-8").splitlines():
        rel, kind, x = line.split(" ", 2)
        man[rel] = (kind, x)
    return man


def entries(tree) -> dict:
    """{path: (kind, sha256 | link target | '-')} of a scanned tree, directories and FIFOs as 'dir' / 'other'."""
    got = {}
    for n in tree.nodes:
        if n.root is None or n.rel is None:
            continue
        rel = n.rel.lstrip("/")
        if n.kind == "file":
            got[rel] = ("file", hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest())
        elif n.kind == "symlink":
            got[rel] = ("link", n.link_target)
        elif n.kind == "dir":
            got[rel] = ("dir", "-")
        else:
            got[rel] = ("other", "-")
    return got


def run_handler(handler, data: bytes, tmp_path: Path):
    """Probe and extract ``data`` with one handler instance; the context, or None when the probe refuses it.
    NotThisFormat and LimitExceeded end the extraction quietly; any other exception propagates."""
    p = tmp_path / "h.bin"
    p.write_bytes(data)
    with open(p, "rb") as f:
        m = handler.probe(f, 0, len(data))
    if m is None:
        return None
    w = Path(tempfile.mkdtemp(dir=tmp_path))
    ctx = ExtractContext(BlobStore(w / "b"), Limits(), w)
    try:
        handler.extract(p, 0, m.length, ctx, m)
    except (NotThisFormat, LimitExceeded):
        pass
    return ctx
