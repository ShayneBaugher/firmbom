"""Shared helpers for the ``test_soc3_*`` files (no tests here)."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "soc3"


def scan(tmp_path: Path, data: bytes, name: str = "image.bin"):
    """Scan ``data`` and return (tree, merged format_info, {member: (bytes or None, meta)}, warnings)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / name
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out, info = {}, {}
    for n in tree.nodes:
        info.update(n.meta.get("format_info", {}))
        if n.parent is not None and n.path.startswith(prefix):
            out[n.path[len(prefix):]] = (tree.blob_path(n).read_bytes() if n.kind == "file" else None, n.meta)
    warns = [w for n in tree.nodes for w in n.meta.get("warnings", [])]
    return tree, info, out, warns


def handler_names(tree) -> set[str]:
    return {n.meta.get("handler") or n.meta.get("format") for n in tree.nodes}
