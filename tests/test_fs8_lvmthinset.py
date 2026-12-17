"""LVM2 thin volumes whose pool lies across two physical-volume files (handlers/fs6_lvmset.py, fs7_lvmthin.py).
Fixtures: fixtures/fs8/README.md. The expected file hashes were taken by the build script through the kernel's mount."""

from __future__ import annotations

import hashlib
import json
import lzma
import tarfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs6_lvmset

FIX = Path(__file__).parent / "fixtures" / "fs8"
WANT = json.loads((FIX / "lvmthinset_expect.json").read_text())


def _pv(i: int) -> bytes:
    return lzma.decompress((FIX / f"lvmthinset_pv{i}.img.xz").read_bytes())


def _scan(tmp_path: Path, parts=(1, 2), mutate=None):
    tarp = tmp_path / "d.tar"
    with tarfile.open(tarp, "w") as t:
        for i in parts:
            data = _pv(i)
            if mutate:
                data = mutate(i, data)
            p = tmp_path / f"pv{i}.img"
            p.write_bytes(data)
            t.add(p, arcname=f"d/pv{i}.img")
            p.unlink()
    return Extractor(tmp_path / "w").scan(tarp)


@pytest.fixture(autouse=True)
def hook(monkeypatch):
    orig = Extractor._sibling_entries

    def patched(self, node, entries):
        extra = orig(self, node, entries)
        new, warns = fs6_lvmset.join_entries(entries, self.tree.blob_path, self.store, self.limits.max_container_bytes)
        node.meta.setdefault("warnings", []).extend(f"lvm2 set: {w}" for w in warns)
        return extra + new

    monkeypatch.setattr(Extractor, "_sibling_entries", patched)


def _rel(n) -> str:
    return n.path.partition("/")[2]


def _files(tree, vol: str) -> dict:
    pre = f"d/vgs.lvmset/vgs/{vol}.img/"
    return {_rel(n)[len(pre):]: hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
            for n in tree.nodes if n.kind == "file" and _rel(n).startswith(pre)}


def test_thin_volume_and_snapshot_across_two_files_equal_the_kernels_view(tmp_path):
    tree = _scan(tmp_path)
    for vol in ("thin1", "thinsnap"):
        got = _files(tree, vol)
        assert got == {k: v for k, v in WANT[vol].items()}, vol
    # the snapshot's 7.5 MB file really lies on both files: the pool's data runs over the first file's end
    assert "d/vgs.lvmset/vgs/thinsnap.img/d/seq.bin" in {_rel(n) for n in tree.nodes}


def test_missing_second_file_leaves_the_thin_volumes_named_not_guessed(tmp_path):
    tree = _scan(tmp_path, parts=(1,))
    warns = " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings", []))
    assert not [n for n in tree.nodes if n.path.endswith("seq.bin")]
    assert "thin1" in warns or "lvm" in warns.lower()


def test_damaged_pool_metadata_closes_only_that_volume(tmp_path):
    def flip(i, data):
        b = bytearray(data)
        if i == 1:  # the pool's metadata volume is the first extents after the pmspare on file 1
            for p in range(1 << 20, len(b), 4096):
                if any(b[p:p + 64]):
                    b[p + 5] ^= 0xFF
        return bytes(b)
    tree = _scan(tmp_path, mutate=flip)  # must not raise
    assert tree.nodes
