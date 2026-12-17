"""Two-digit split parts (``X.gz.01 X.gz.02``) joined by arc_split (round 6)."""

from __future__ import annotations

import gzip
import hashlib
import os
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_split as sp

PAYLOAD = b"".join(b"line %06d of the Acme bootloader notes\n" % i for i in range(4000))


def _parts(d: Path, stem: str, first: int, n: int) -> list[str]:
    blob = gzip.compress(PAYLOAD, mtime=0)
    step = -(-len(blob) // n)
    names = []
    for i in range(n):
        name = f"{stem}.{first + i:02d}"
        (d / name).write_bytes(blob[i * step:(i + 1) * step])
        names.append(name)
    return names


def test_find_sets_two_digit():
    sets = {s.joined: s for s in sp.find_sets(["a.gz.01", "a.gz.02", "a.gz.03", "b.tar.xz.00", "b.tar.xz.01",
                                                "libfoo.so.01", "libfoo.so.02", "data.01", "data.02", "c.gz.02", "c.gz.03"])}
    assert sets["a.gz"].ok and sets["a.gz"].parts == ["a.gz.01", "a.gz.02", "a.gz.03"]
    assert sets["b.tar.xz"].ok and sets["b.tar.xz"].parts == ["b.tar.xz.00", "b.tar.xz.01"]
    assert "libfoo.so" not in sets and "data" not in sets  # not archive extensions
    assert not sets["c.gz"].ok  # does not start at part 1


def test_gap_reported():
    (s,) = sp.find_sets(["a.gz.01", "a.gz.03"])
    assert not s.ok and "missing part 2" in s.problems


@pytest.mark.parametrize("first", [0, 1])
def test_scan_joined_gz_member(tmp_path, first):
    d = tmp_path / "in"
    d.mkdir()
    names = _parts(d, "acme.log.gz", first, 3)
    tree = Extractor(tmp_path / "w").scan(d / names[0])
    shas = {n.sha256 for n in tree.nodes if n.kind == "file" and n.sha256}
    assert hashlib.sha256(PAYLOAD).hexdigest() in shas


def test_second_part_alone_is_not_a_set(tmp_path):
    d = tmp_path / "in"
    d.mkdir()
    names = _parts(d, "acme.log.gz", 1, 3)
    assert sp._first_part_set(d / names[1]) is None
    os.remove(d / names[2])
    assert sp._first_part_set(d / names[0]) is not None  # two parts still form a set; the gzip trailer decides
