"""Real-image findings of round 4 (u4/real): fixtures cut from public images."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "real4"


def _nodes(tmp_path, name: str):
    r = scan(FIX / name, tmp_path / "w", isolate=False)
    return {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}


def test_uimage_script_is_the_script_not_a_gzip_payload(tmp_path: Path):
    nodes = _nodes(tmp_path, "tftpboot.scr")
    assert "payload.gz" not in nodes
    sh = [n for p, n in nodes.items() if p.endswith(".sh")]
    assert len(sh) == 1 and sh[0].size == 724


def test_uimage_script_built_by_mkimage(tmp_path: Path):
    nodes = _nodes(tmp_path, "acme-none.scr")
    sh = [n for p, n in nodes.items() if p.endswith(".sh")]
    assert len(sh) == 1 and sh[0].size == len(b"echo hello from acme\nsetenv bootargs console=ttyS0\nboot\n")

