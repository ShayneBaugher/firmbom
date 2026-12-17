"""RAID-Z Q/R parity reconstruction (handlers/fs8_raidz.py, used by fs7_zfsset.py). Fixtures: fixtures/fs8/README.md.

Pools written by the Ubuntu 6.8 kernel's OpenZFS module; the expected tree is the source tree's own hashes."""

from __future__ import annotations

import hashlib
import json
import lzma
import random
import tarfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs8_raidz as R

FIX7 = Path(__file__).parent / "fixtures" / "fs7"
FIX8 = Path(__file__).parent / "fixtures" / "fs8"
WANT = json.loads((FIX7 / "zfs7_tree.json").read_text())


def _dev(pool: str, i: int) -> bytes:
    fix, name = (FIX8, f"zfs8_{pool}_dev{i}.img.xz") if pool == "zr3" else (FIX7, f"zfs7_{pool}_dev{i}.img.xz")
    return lzma.decompress((fix / name).read_bytes())


def _scan(tmp_path: Path, pool: str, n: int, skip=()):
    tmp_path.mkdir(parents=True, exist_ok=True)
    tarp = tmp_path / "set.tar"
    with tarfile.open(tarp, "w") as t:
        for i in range(1, n + 1):
            if i in skip:
                continue
            p = tmp_path / f"dev{i}.img"
            p.write_bytes(_dev(pool, i))
            t.add(p, arcname=p.name)
            p.unlink()
    tree = Extractor(tmp_path / "w").scan(tarp)
    got = {}
    for nd in tree.nodes:
        if "/tank/" not in nd.path:
            continue
        rel = nd.path.split("/tank/", 1)[1]
        if nd.kind == "file":
            got[rel] = ["file", hashlib.sha256(tree.blob_path(nd).read_bytes()).hexdigest()]
        elif nd.kind == "symlink":
            got[rel] = ["link", nd.link_target]
        elif nd.kind == "dir":
            got[rel] = ["dir", "-"]
    warns = " ".join(str(w) for nd in tree.nodes for w in nd.meta.get("warnings", []))
    return got, warns


def _bad(got):
    return [(k, got.get(k)) for k, v in WANT.items() if got.get(k) != v]


@pytest.mark.parametrize("skip", [(1, 2), (3, 4)])
def test_raidz2_two_missing_disks_rebuilt(tmp_path, skip):
    got, _w = _scan(tmp_path, "zr2", 4, skip)
    assert not _bad(got), _bad(got)[:3]


@pytest.mark.parametrize("skip", [(1, 2, 3), (2, 4, 5)])
def test_raidz3_three_missing_disks_rebuilt(tmp_path, skip):
    got, _w = _scan(tmp_path, "zr3", 5, skip)
    assert not _bad(got), _bad(got)[:3]


def test_raidz3_two_missing_disks_rebuilt(tmp_path):
    got, _w = _scan(tmp_path, "zr3", 5, (2, 5))
    assert not _bad(got)


def test_raidz2_three_missing_is_named_not_guessed(tmp_path):
    got, warns = _scan(tmp_path, "zr2", 4, (1, 2, 3))
    assert "spread over several devices" in warns  # one file alone is no set: fs6 names the vdev closed
    assert "big.txt" not in got


def _make(rng, n, parity, plen, short):
    data = [bytes(rng.getrandbits(8) for _ in range(plen - (1 if j >= n - short else 0))) for j in range(n)]
    pad = [d.ljust(plen, b"\0") for d in data]
    cols = []
    for p in range(parity):
        acc = bytes(plen)
        for j in range(n):
            acc = R._xor(acc, R._scale(pad[j], R.coefficient(p, j, n)))
        cols.append(acc)
    return data, cols


@pytest.mark.parametrize("parity,n,missing", [(1, 4, [2]), (2, 5, [0, 4]), (2, 5, [1, 2]), (3, 6, [0, 3, 5]),
                                              (3, 4, [0, 1, 2]), (3, 6, [1])])
def test_rebuild_matches_a_direct_encoding(parity, n, missing):
    rng = random.Random(7)
    data, par = _make(rng, n, parity, 64, 2)
    sizes = [64] * parity + [len(d) for d in data]
    cols = par + [None if j in missing else d for j, d in enumerate(data)]
    assert R.rebuild(cols, parity, sizes) == data


def test_rebuild_with_a_missing_parity_column_and_too_many_losses():
    rng = random.Random(3)
    data, par = _make(rng, 5, 3, 32, 0)
    sizes = [32] * 3 + [32] * 5
    cols = [None, par[1], par[2]] + [None if j in (1, 3) else d for j, d in enumerate(data)]
    assert R.rebuild(cols, 3, sizes) == data  # Q and R are enough for two columns
    cols = [None, None, par[2]] + [None if j in (1, 3) else d for j, d in enumerate(data)]
    assert R.rebuild(cols, 3, sizes) is None


def test_gf_arithmetic():
    assert R.gmul(2, 0x80) == 0x1D
    for a in range(1, 256):
        assert R.gmul(a, R.ginv(a)) == 1
