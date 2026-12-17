"""Round 8, lane u8/engine: the container time allowance, known whole-file streams, small files held for identification."""

from __future__ import annotations

import io
import lzma
import struct
import time
import zlib
from pathlib import Path

import pytest

from firmbom.extract import engine as engine_mod
from firmbom.extract.base import Budget, LimitExceeded, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.salvage.known import known_stream


# -- the allowance ------------------------------------------------------------------------------------------------

def test_allowance_scales_with_the_source_and_keeps_a_ceiling():
    lim = Limits()
    assert lim.allowance(None) == (1800.0, 5400.0)
    assert lim.allowance(1 << 30) == (1800.0, 5400.0)  # 1 GiB at 1 MiB/s is 1024 s: the base allowance holds
    work, wall = lim.allowance(8 << 30)
    assert work == 8192.0 and wall == 21600.0  # a hard ceiling on the wall clock
    assert lim.allowance(1 << 50)[0] == 21600.0  # and on the work
    assert Limits(container_timeout_s=50000.0).allowance(None)[0] == 50000.0  # a base above the ceiling is honoured


def _burn(seconds: float) -> None:
    end = time.process_time() + seconds
    while time.process_time() < end:
        sum(range(1000))


def test_waiting_does_not_use_the_work_allowance():
    lim = Limits(container_timeout_s=0.4)
    b = Budget(lim, deadline=time.monotonic() + 100)
    time.sleep(0.8)  # waiting for other programs: not work
    b.check("time")


def test_cpu_use_stops_at_the_work_allowance_and_names_it():
    lim = Limits(container_timeout_s=0.3)
    b = Budget(lim, deadline=time.monotonic() + 100)
    _burn(0.6)
    with pytest.raises(LimitExceeded) as e:
        b.check("time")
    assert e.value.budget == "container_timeout_s" and "work allowance" in str(e.value)


def test_the_wall_clock_ceiling_stops_and_says_so():
    b = Budget(Limits(), deadline=time.monotonic() - 1)
    with pytest.raises(LimitExceeded) as e:
        b.check("time")
    assert e.value.budget == "container_wall_s" and "wall-clock ceiling" in str(e.value)


def test_work_counts_the_io_the_container_asked_for():
    lim = Limits(container_timeout_s=1.0, container_io_rate_bytes_s=1 << 20)
    b = Budget(lim, deadline=time.monotonic() + 100)
    b.bytes_written = 8 << 20  # 8 s at the nominal 1 MiB/s (only used where the platform gives no I/O counters)
    from firmbom.extract import base
    if base._process_io_bytes() is None:
        with pytest.raises(LimitExceeded):
            b.check("time")


# -- whole-file streams -------------------------------------------------------------------------------------------

def _xz(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)


def test_xz_framing_gives_stream_count_and_size(tmp_path):
    one = _xz(b"acme" * 5000)
    two = _xz(b"widgets" * 3000)
    p = tmp_path / "a.xz"
    p.write_bytes(one + b"\x00" * 8 + two + b"\x00" * 4)  # stream padding between and after
    got = known_stream(p, p.stat().st_size)
    assert got == {"format": "xz", "streams": 2, "uncompressed": 20000 + 21000}


def test_xz_with_foreign_bytes_after_it_is_not_a_known_stream(tmp_path):
    p = tmp_path / "a.xz"
    p.write_bytes(_xz(b"acme" * 100) + b"trailing data that is not a stream")
    assert known_stream(p, p.stat().st_size) is None


def test_xz_with_a_damaged_index_is_not_known(tmp_path):
    raw = bytearray(_xz(b"acme" * 100))
    raw[-14] ^= 0xFF  # inside the index
    p = tmp_path / "a.xz"
    p.write_bytes(bytes(raw))
    assert known_stream(p, p.stat().st_size) is None


def _zstd_raw_frame(payload: bytes) -> bytes:
    assert len(payload) < 256
    hdr = struct.pack("<IBB", 0xFD2FB37D, 0x20, len(payload))  # single segment, 1-byte content size
    return hdr + (1 | (len(payload) << 3)).to_bytes(3, "little") + payload  # one last raw block


def test_zstd_frames_are_walked_to_the_end(tmp_path):
    p = tmp_path / "a.zst"
    p.write_bytes(_zstd_raw_frame(b"acme" * 10) + _zstd_raw_frame(b"w" * 7))
    assert known_stream(p, p.stat().st_size) == {"format": "zstd", "streams": 2, "uncompressed": 47}
    p.write_bytes(_zstd_raw_frame(b"acme" * 10) + b"junk")
    assert known_stream(p, p.stat().st_size) is None
    p.write_bytes(_zstd_raw_frame(b"acme" * 10)[:-3])  # cut inside the block
    assert known_stream(p, p.stat().st_size) is None


def _scan(p: Path, work: Path, limits: Limits, isolate: bool = False):
    ex = Extractor(work, limits, isolate=isolate)
    return ex, ex.scan(p)


def test_a_stream_stopped_by_a_size_limit_is_not_carved(tmp_path, monkeypatch):
    calls = []
    real = Extractor.carve
    monkeypatch.setattr(Extractor, "carve", lambda self, *a, **k: calls.append(a) or real(self, *a, **k))
    p = tmp_path / "acme.img.xz"
    p.write_bytes(_xz(bytes(1 << 20)))
    ex, tree = _scan(p, tmp_path / "work", Limits(max_file_bytes=64 << 10))
    root = tree.nodes[0]
    assert not calls
    assert root.meta["whole_stream"]["uncompressed"] == 1 << 20
    why = root.meta["unextracted"]
    assert "xz stream" in why and "max_file_bytes" in why and str(1 << 20) in why
    assert any(c["path"] == root.path for c in tree.stats.unextracted_containers)


def test_a_stream_followed_by_other_data_is_still_carved(tmp_path, monkeypatch):
    calls = []
    real = Extractor.carve
    monkeypatch.setattr(Extractor, "carve", lambda self, *a, **k: calls.append(a) or real(self, *a, **k))
    p = tmp_path / "acme.xz"
    p.write_bytes(_xz(bytes(1 << 20)) + b"unexplained trailing bytes" * 400)
    _scan(p, tmp_path / "work", Limits(max_file_bytes=64 << 10))
    assert calls


# -- small files ----------------------------------------------------------------------------------------------------

def _tar_of(files: dict[str, bytes]) -> bytes:
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = 1700000000
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.parametrize("isolate", [False, True])
def test_small_files_are_identified_without_reopening_them(tmp_path, monkeypatch, isolate):
    gz = zlib.compress(b"acme")  # a zlib stream, small
    files = {f"d/f{i}.txt": f"widget {i}\n".encode() * 3 for i in range(40)}
    files["d/data.z"] = gz * 3
    files["big.bin"] = bytes(range(256)) * 200  # 51 KiB: over the limit, opened as before
    p = tmp_path / "acme.tar"
    p.write_bytes(_tar_of(files))
    opened: list[str] = []
    real_open = open

    def counting(file, *a, **k):
        opened.append(str(file))
        return real_open(file, *a, **k)

    monkeypatch.setattr(engine_mod, "open", counting, raising=False)
    work = tmp_path / "work"
    ex, tree = _scan(p, work, Limits(), isolate=isolate)
    blobs = [o for o in opened if str(work / "blobs") in o]
    assert len(tree.nodes) > 40
    assert len(blobs) <= 4, blobs  # the big file, and no more than a handful of others (a nested container's own opens)
    ex2 = Extractor(tmp_path / "w2", Limits(), isolate=isolate)
    assert ex2.scan(p).nodes[0].sha256 == tree.nodes[0].sha256


def test_the_identification_from_memory_equals_the_one_from_disk(tmp_path):
    files = {f"d/f{i}.txt": f"widget {i}\n".encode() for i in range(10)}
    files["d/a.z"] = zlib.compress(b"widgets" * 200)
    p = tmp_path / "acme.tar"
    p.write_bytes(_tar_of(files))
    _ex, with_mem = _scan(p, tmp_path / "w1", Limits())
    ex = Extractor(tmp_path / "w2", Limits(), isolate=False)
    monkey = ex  # same engine with the memory path switched off
    monkey._keep_small = lambda: setattr(monkey, "_run_small", {})  # type: ignore[method-assign]
    without = monkey.scan(p)
    a = [(n.path, n.fmt, n.sha256, n.extracted) for n in with_mem.nodes]
    b = [(n.path, n.fmt, n.sha256, n.extracted) for n in without.nodes]
    assert a == b
