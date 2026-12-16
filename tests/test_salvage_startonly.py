"""Start-only formats behind an unknown header (salvage item 1): found when their probe validates, never in noise."""

from __future__ import annotations

import random
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "salvage"
EROFS_FILES = {
    "f6bfc387eb7b9e5733babc983500c0b57e9aca2c7bda77ce0a88e57f6e0080b5",  # usr/share/README
    "449e436143ea6b7bdc4520f8f185876f187a5c98463c9c2421e2739ecd6cc290",  # etc/acme.conf
}


def _scan(tmp_path: Path, data: bytes, name: str = "fw.bin"):
    img = tmp_path / name
    img.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(img)


def _hashes(tree) -> set[str]:
    return {n.sha256 for n in tree.nodes if n.sha256}


def test_fixture_is_erofs_at_zero(tmp_path: Path):
    tree = _scan(tmp_path, (FIX / "erofs_small.img").read_bytes())
    assert EROFS_FILES <= _hashes(tree)


def test_erofs_behind_unknown_headers(tmp_path: Path):
    img = (FIX / "erofs_small.img").read_bytes()
    rng = random.Random(3)
    for k, header in enumerate((rng.randbytes(64), b"ACMF" + bytes(508), rng.randbytes(4096), rng.randbytes(36))):
        d = tmp_path / f"c{k}"
        d.mkdir()
        tree = _scan(d, header + img)
        assert EROFS_FILES <= _hashes(tree), (k, len(header))
        child = next(n for n in tree.nodes if n.meta.get("salvage"))
        assert child.meta["salvage"]["method"] == "start_only"
        assert child.meta["salvage"]["header_bytes"] == len(header)
        assert child.meta["offset"] == len(header)


def test_start_only_format_in_a_gap_after_a_carved_one(tmp_path: Path):
    sq = (FIX / "squashfs_small.img").read_bytes()
    er = (FIX / "erofs_small.img").read_bytes()
    tree = _scan(tmp_path, sq + bytes(512) + er)
    assert EROFS_FILES <= _hashes(tree)


def test_noise_finds_nothing(tmp_path: Path):
    rng = random.Random(11)
    for i in range(40):
        d = tmp_path / f"n{i}"
        d.mkdir()
        tree = _scan(d, rng.randbytes(70_000))
        assert not any(n.meta.get("salvage") for n in tree.nodes), i
        assert len(tree.nodes) == 1


def test_degenerate_short_magics_are_not_searched(tmp_path: Path):
    # zero padding must not make the "00 00" magic of a handler probe at every 512 bytes
    from firmbom.extract.salvage import startonly

    ex = Extractor(tmp_path / "w", isolate=False)
    idx = startonly.index(ex)
    cands = startonly.candidates(bytes(1 << 17), idx, allow_zero=True)
    assert not any(h.name == "ebl" for hs in cands.values() for h in hs)


def test_probe_cap_is_recorded(tmp_path: Path, monkeypatch):
    from firmbom.extract.salvage import startonly

    monkeypatch.setattr(startonly, "MAX_PROBES", 0)
    tree = _scan(tmp_path, random.Random(5).randbytes(256) + (FIX / "erofs_small.img").read_bytes())
    assert any("start-only salvage capped" in s for s in tree.stats.limits_hit), tree.stats.limits_hit
    assert not EROFS_FILES <= _hashes(tree)
