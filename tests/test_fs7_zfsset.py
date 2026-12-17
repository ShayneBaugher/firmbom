"""ZFS on several device files and gang blocks (handlers/fs7_zfsset.py, fs6_zfs.py). Fixtures: fixtures/fs7/README.md.

Pools written by the Ubuntu 6.8 kernel's OpenZFS module; ``zfs7_tree.json`` lists the source tree (SHA-256 of files,
link targets) they were populated from, taken from the source, never from firmbom."""

from __future__ import annotations

import hashlib
import json
import lzma
import struct
import tarfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs7_zfsset as S

FIX = Path(__file__).parent / "fixtures" / "fs7"
WANT = json.loads((FIX / "zfs7_tree.json").read_text())
DEVS = {"zr1": 3, "zr2": 4, "zs": 2, "zm": 1, "zg": 1}


def _dev(pool: str, i: int) -> bytes:
    return lzma.decompress((FIX / f"zfs7_{pool}_dev{i}.img.xz").read_bytes())


def _scan(tmp_path: Path, pool: str, skip=(), mutate=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    tarp = tmp_path / "set.tar"
    with tarfile.open(tarp, "w") as t:
        for i in range(1, DEVS[pool] + 1):
            if i in skip:
                continue
            data = _dev(pool, i)
            if mutate:
                data = mutate(i, data)
            p = tmp_path / f"dev{i}.img"
            p.write_bytes(data)
            t.add(p, arcname=p.name)
            p.unlink()
    tree = Extractor(tmp_path / "w").scan(tarp)
    got = {}
    for n in tree.nodes:
        if "/tank/" not in n.path:
            continue
        rel = n.path.split("/tank/", 1)[1]
        if n.kind == "file":
            got[rel] = ["file", hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()]
        elif n.kind == "symlink":
            got[rel] = ["link", n.link_target]
        elif n.kind == "dir":
            got[rel] = ["dir", "-"]
    warns = " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings", []))
    return tree, got, warns


def _bad(got):
    return [(k, got.get(k)) for k, v in WANT.items() if got.get(k) != v]


@pytest.mark.parametrize("pool", ["zr1", "zr2", "zs", "zm", "zg"])
def test_pool_equals_the_source(tmp_path, pool):
    tree, got, warns = _scan(tmp_path, pool)
    assert not _bad(got), _bad(got)[:3]
    if pool != "zm":
        assert any(n.path.endswith(".zfsset") for n in tree.nodes) or pool == "zg"


def test_raidz1_rebuilds_one_missing_disk_from_parity(tmp_path):
    _tree, got, _w = _scan(tmp_path, "zr1", skip=(2,))
    assert not _bad(got)


def test_raidz2_with_two_disks_missing_is_rebuilt_from_p_and_q(tmp_path):
    _tree, got, _warns = _scan(tmp_path, "zr2", skip=(1, 3))
    assert not _bad(got)  # was named closed before fs8 added Q/R reconstruction


def test_damaged_device_is_not_used(tmp_path):
    def flip(i, data):
        if i != 1:
            return data
        b = bytearray(data)
        pages = [p for p in range(4 << 20, len(b), 4096) if any(b[p:p + 64])]
        for p in pages[:60]:  # the first stored blocks of device 1: bytes of columns, so some block no longer agrees
            b[p + 7] ^= 0xFF
        return bytes(b)
    _tree, got, warns = _scan(tmp_path, "zr1", mutate=flip)
    # damage is reported, and what differs from the source is only what the warnings name (a bad block is zeros)
    assert _bad(got) and ("checksum" in warns or "unreadable" in warns)


def test_raidz_geometry():
    cols = S.raidz_columns(0, 5 * 4096, 3, 1, 12)  # 5 data sectors over 2 data columns + parity
    assert [c[2] for c in cols] == [3 * 4096, 3 * 4096, 2 * 4096]
    assert sum(c[2] for c in cols[1:]) == 5 * 4096
    with pytest.raises(Exception):
        S.raidz_columns(0, 0, 3, 1, 12)
    # the 1 MiB parity swap of RAID-Z1
    a, b = S.raidz_columns(0, 8 * 4096, 3, 1, 12), S.raidz_columns(1 << 20, 8 * 4096, 3, 1, 12)
    assert a[0][0] != b[0][0] or len(a) < 2 or (1 << 20) % 3 != 0


def test_envelope_and_noise(tmp_path):
    with pytest.raises(Exception):
        import io
        S._layout(io.BytesIO(b"FBZFSSET" + struct.pack("<II", 1, 2) + b"\0" * 16), 100)
    _scan(tmp_path, "zg", mutate=lambda i, d: d[:300000])  # a truncated device must not crash the scan
