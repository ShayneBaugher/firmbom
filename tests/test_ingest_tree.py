"""Importing a directory tree: a file the host refuses to open is recorded, the rest still imported."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract import base


def test_unreadable_file_is_recorded_not_fatal(tmp_path: Path, monkeypatch):
    root = tmp_path / "root"
    (root / "bin").mkdir(parents=True)
    (root / "bin" / "blocked").write_bytes(b"\x7fELF" + bytes(60))
    (root / "bin" / "fine").write_bytes(b"hello")
    real_open = open

    def guarded(p, *a, **k):
        if str(p).endswith("blocked"):
            raise OSError(22, "Invalid argument")
        return real_open(p, *a, **k)

    monkeypatch.setattr(base, "open", guarded, raising=False)
    ctx = base.ExtractContext(base.BlobStore(tmp_path / "store"), base.Limits(), tmp_path)
    ctx.ingest_tree(root)
    kinds = {rel: e.kind for rel, e in ctx.entries.items()}
    assert kinds["bin/fine"] == "file" and kinds["bin/blocked"] == "other"
    assert any("bin/blocked" in w and "unreadable" in w for w in ctx.warnings)