"""Round 9, lane u9/engine: named leaves (a raw Cortex-M image by its vector table), the oci merged-view flag, and
the work allowance of speculative stream decodes."""

from __future__ import annotations

import argparse
import io
import os
import random
import struct
import zlib

import pytest

from firmbom.analyze.view import ScanView
from firmbom.extract.base import BlobStore, ExtractContext, Limits, NotThisFormat
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import real9_cortexm as cm
from firmbom.extract.registry import by_name


def _code(n: int, seed: int = 1) -> bytes:
    rnd = random.Random(seed)
    return bytes(rnd.choice(b"\x00\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0\xd0\xe0\xf0\x46\x47\x4b\x68")
                 for _ in range(n))


def _image(words: dict[int, int], size: int = 1024) -> bytes:
    table = [0] * 16
    for i, v in words.items():
        table[i] = v
    return struct.pack("<16I", *table) + _code(size - 64)


# a Cortex-M0: reset, NMI, HardFault and SysTick only
M0 = {0: 0x20002000, 1: 0x08000101, 2: 0x080001A3, 3: 0x080001A5, 15: 0x080001A7}
M4 = {**M0, 4: 0x080001C1, 5: 0x080001C3, 6: 0x080001C5, 11: 0x080001C7, 14: 0x080001C9}


def _scan(tmp_path, data: bytes, name: str = "fw.bin", isolate: bool = False):
    p = tmp_path / name
    p.write_bytes(data)
    return Extractor(tmp_path / ("w-" + name), isolate=isolate).scan(p)


@pytest.mark.parametrize("words", [M0, M4], ids=["m0", "m4"])
def test_a_vector_table_names_the_image_and_it_stays_a_leaf(tmp_path, words):
    tree = _scan(tmp_path, _image(words))
    root = tree.nodes[0]
    assert root.fmt == "data" and root.meta["named_leaf"]["format"] == "cortexm-image" and not root.extracted
    info = root.meta["named_leaf"]
    assert info["handler"] == "cortexm-image" and info["initial_sp"] == "0x20002000"
    assert info["reset_vector"] == f"{words[1]:#010x}" and info["handlers"] == len(words) - 1
    # every detector that scans leaves still gets the image
    assert root in list(ScanView(tree).leaf_files())
    assert tree.stats.unextracted_containers == [] and tree.stats.errors == []


def test_the_result_is_deterministic_and_the_same_isolated(tmp_path):
    a = _scan(tmp_path, _image(M4), "a.bin").nodes[0].meta["named_leaf"]
    b = _scan(tmp_path, _image(M4), "b.bin", isolate=True).nodes[0].meta["named_leaf"]
    assert a == b


def test_a_named_leaf_is_not_extracted_if_asked(tmp_path):
    h = by_name("cortexm-image")
    assert h.named_leaf and not h.magics
    p = tmp_path / "fw.bin"
    p.write_bytes(_image(M0))
    ctx = ExtractContext(BlobStore(tmp_path / "b"), Limits(), tmp_path)
    with pytest.raises(NotThisFormat):
        h.extract(p, 0, None, ctx, h.probe(io.BytesIO(p.read_bytes()), 0, p.stat().st_size))


@pytest.mark.parametrize("what,words,size", [
    ("sp outside sram", {**M0, 0: 0x08000000}, 1024),
    ("sp unaligned", {**M0, 0: 0x20002002}, 1024),
    ("reserved word set", {**M0, 8: 0x08000101}, 1024),
    ("reset zero", {**M0, 1: 0}, 1024),
    ("only the three required", {0: 0x20002000, 1: 0x08000101, 2: 0x080001A3, 3: 0x080001A5}, 1024),
    ("arm-state handler (bit 0 clear)", {**M0, 15: 0x080001A6}, 1024),
    ("handlers more than 16 MiB apart", {**M0, 15: 0x09800001}, 1024),
    ("span beyond the file", {**M0, 15: 0x08004001}, 1024),
    ("too small", M0, 128),
])
def test_near_misses_stay_data(tmp_path, what, words, size):
    tree = _scan(tmp_path, _image(words, size))
    root = tree.nodes[0]
    assert root.fmt in (None, "data") and "named_leaf" not in root.meta, what


def test_noise_never_names_an_image(tmp_path):
    rnd = random.Random(7)
    for n in range(300):
        assert cm.vector_table(rnd.randbytes(64), 4096) is None
    assert cm.vector_table(b"\x00" * 64, 4096) is None
    assert cm.vector_table(b"\xff" * 64, 4096) is None
    blob = zlib.compress(_code(5000, 3) * 3)
    assert _scan(tmp_path, blob).nodes[0].meta.get("named_leaf") is None


def test_the_vector_table_is_only_read_at_offset_zero():
    h = by_name("cortexm-image")
    data = b"\x00" * 64 + _image(M0)
    assert h.probe(io.BytesIO(data), 64, len(data)) is None
    assert not h.carvable


def test_a_container_that_has_a_named_leaf_member_keeps_its_member_a_leaf(tmp_path):
    import tarfile
    p = tmp_path / "pack.tar"
    with tarfile.open(p, "w") as tf:
        data = _image(M4)
        ti = tarfile.TarInfo("firmware/app.bin")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    tree = Extractor(tmp_path / "w", isolate=False).scan(p)
    member = next(n for n in tree.nodes if n.path.endswith("firmware/app.bin"))
    assert member.fmt == "data" and member.meta["named_leaf"]["format"] == "cortexm-image" and not member.extracted
    assert member in list(ScanView(tree).leaf_files())


# ------------------------------------------------------------------------------------ the oci flag
def test_the_oci_merged_view_flag_sets_the_limit(monkeypatch, tmp_path):
    from firmbom import cli, scan as scan_mod
    from firmbom.cli import scan as cli_scan

    seen: dict = {}

    class Stop(Exception):
        pass

    def fake_scan(src, work, **kw):
        seen["limits"] = kw["limits"]
        raise Stop

    monkeypatch.setattr(scan_mod, "scan", fake_scan)
    parser = argparse.ArgumentParser()
    cli._add_scan(parser.add_subparsers(dest="cmd"))
    img = tmp_path / "x.bin"
    img.write_bytes(b"x" * 64)
    for flag, expect in ((False, False), (True, True)):
        ns = parser.parse_args(["scan", str(img), "-o", str(tmp_path / "o"), "-w", str(tmp_path / "w")])
        if flag:
            ns.oci_merged_view = True  # what the --oci-merged-view option sets
        with pytest.raises(Stop):
            cli_scan._cmd_scan(ns)
        assert seen["limits"].oci_merged_view is expect


# ------------------------------------------------------------------------- salvage work allowance
def test_speculative_decodes_use_the_work_allowance_not_the_wall_clock():
    from firmbom.extract.salvage import streams

    clock = streams.WorkClock(Limits(container_timeout_s=0.3), 1000)
    assert clock.wall_s == pytest.approx(0.9) and clock.work_limit_s == pytest.approx(0.3)
    import time
    time.sleep(0.4)  # waiting does not use work
    assert not clock.expired()
    end = time.process_time() + 0.35
    while time.process_time() < end:
        pass
    assert clock.expired()
    big = streams.WorkClock(Limits(container_timeout_s=10.0), 64 << 30)  # grown with the source, up to the ceiling
    assert big.work_limit_s == Limits().container_ceiling_s


def test_a_decode_stops_when_the_clock_is_over(tmp_path):
    from firmbom.extract.salvage import streams

    class Over:
        def expired(self):
            return True

    raw = tmp_path / "s.bin"
    c = zlib.compressobj(wbits=-15)
    raw.write_bytes(c.compress(os.urandom(0) + _code(1 << 20)) + c.flush())
    streams_clock = streams.WorkClock(Limits(), 1 << 20)
    streams_clock.expired = Over().expired  # type: ignore[method-assign]
    assert streams.decode_deflate(raw, 0, tmp_path / "o", 1 << 30, streams_clock) is None
    ok = streams.decode_deflate(raw, 0, tmp_path / "o2", 1 << 30, streams.WorkClock(Limits(), 1 << 20))
    assert ok is not None and ok.written == 1 << 20 and ok.eof


@pytest.mark.parametrize("name", ["acme-cortex-m0.bin", "acme-cortex-m4.bin"])
def test_images_built_by_an_arm_toolchain_are_named(tmp_path, name):
    from pathlib import Path
    src = Path(__file__).parent / "fixtures" / "eng9" / name
    tree = Extractor(tmp_path / "w", isolate=False).scan(src)
    root = tree.nodes[0]
    assert root.fmt == "data" and root.meta["named_leaf"]["format"] == "cortexm-image" and not root.extracted
    assert root.meta["named_leaf"]["initial_sp"] == "0x20002000"
    assert root.meta["named_leaf"]["reset_vector"] == "0x08000075"
