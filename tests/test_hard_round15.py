"""Hostile-input limits for zip paths (harden lane, round 15): PPMd members honour the time limit, and central
directories whose entries overlap are read once.

Same helpers and promises as ``test_hard_round4.py``; nothing large is committed."""

from __future__ import annotations

import struct
import zipfile
import zlib
from pathlib import Path

import pytest

from firmbom.extract.base import LimitExceeded
from firmbom.extract.handlers import cod_zipmethods as zm

FIXT = Path(__file__).parent / "fixtures"


def _lfh(name: bytes, method: int, crc: int, cs: int, us: int) -> bytes:
    return b"PK\3\4" + struct.pack("<HHHHHIIIHH", 20, 0, method, 0, 0x21, crc, cs, us, len(name), 0) + name


def _cdh(name: bytes, method: int, crc: int, cs: int, us: int, off: int) -> bytes:
    return b"PK\1\2" + struct.pack("<HHHHHHIIIHHHHHII", 20, 20, 0, method, 0, 0x21, crc, cs, us, len(name), 0, 0, 0, 0,
                                   0, off) + name


def _overlapping_zip(copies: int, payload: bytes) -> bytes:
    """One stored member; the central directory lists it ``copies`` times under different names."""
    crc = zlib.crc32(payload)
    body = _lfh(b"m0", 0, crc, len(payload), len(payload)) + payload
    cd = b"".join(_cdh(b"m%d" % i, 0, crc, len(payload), len(payload), 0) for i in range(copies))
    eocd = b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, copies, copies, len(cd), len(body), 0)
    return body + cd + eocd


def _scan(tmp_path: Path, data: bytes, name: str):
    from firmbom.extract.base import Limits
    from firmbom.extract.engine import Extractor
    p = tmp_path / name
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w", Limits(container_timeout_s=20)).scan(p)
    return tree


def test_overlapping_entries_are_read_once(tmp_path):
    tree = _scan(tmp_path, _overlapping_zip(2000, b"hello world " * 50), "o.zip")
    files = [n for n in tree.nodes if n.kind == "file" and n.path != "o.zip"]
    assert [n.path.rsplit("/", 1)[-1] for n in files] == ["m0"]
    assert tree.stats.errors == []


def test_overlapping_detection_ignores_an_honest_archive(tmp_path):
    p = tmp_path / "ok.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_STORED) as z:
        for i in range(50):
            z.writestr(f"d/f{i}", b"x" * (i + 1))
        z.writestr("empty", b"")
    with zipfile.ZipFile(p) as z:
        assert zm.overlapping(z.infolist()) == {}


def test_base_directory_of_thousands_of_files_hashes_only_a_few(tmp_path):
    """--base on a directory: at most MAX_CANDIDATES files are hashed, whatever the directory holds."""
    import time

    from firmbom.extract.handlers import eng13_payloaddelta as pd

    class Ctx:
        def check(self):
            pass

    names = []
    for i in range(3000):
        (tmp_path / f"f{i}.img").write_bytes(b"\1" * 8192)
        names.append(f"f{i}.img")
    part = {"name": "system", "old": {"hash": "00" * 32, "size": 8192}}
    t0 = time.time()
    found, tried = pd.find_base(Ctx(), part, tmp_path, names, {})
    assert found is None and tried == pd.MAX_CANDIDATES
    assert time.time() - t0 < 10


def test_base_hash_matches_but_source_extent_lies_past_its_end_gives_zeros_not_work():
    """A base whose hash matches proves nothing about the operations: an extent that starts beyond the base is zeros,
    and a count over the bound is refused (see round 14)."""
    import io

    from firmbom.extract.handlers import eng13_payloaddelta as pd

    class Ctx:
        def check(self):
            pass

    op = {"type": pd.OP_SOURCE_COPY, "src_ext": [(1 << 20, 4)], "dst": [(0, 4)], "dst_len": None}
    sink = io.BytesIO()
    pd.apply(Ctx(), op, lambda: b"", io.BytesIO(b"7" * 4096), 4096, 4096, sink, pd.Path("."))
    assert sink.getvalue() == b"\0" * 4 * 4096


def test_ppmd_member_stops_at_the_time_limit():
    z = zipfile.ZipFile(FIXT / "cod5" / "ppmd8" / "restart.zip")
    zi = z.infolist()[0]
    assert zi.compress_type == 98
    raw = zm.raw_bytes(z.fp, zi)
    calls = []

    def tick():
        calls.append(1)
        raise LimitExceeded("work allowance used")

    with pytest.raises(LimitExceeded):
        zm.decode(98, raw, zi.file_size, 1 << 30, zi.flag_bits, tick)
    assert len(calls) == 1
    # without a tick the member still decodes and checks
    assert len(zm.member(z.fp, zi, 1 << 30)) == zi.file_size
