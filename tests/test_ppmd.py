"""PPMd variant H (7z coder 03 04 01, RAR 3.x text mode) and RAR 1.5: decoders and their archive integration.

Real data: libarchive's 7z and RAR fixtures (tests/fixtures/ppmd, BSD-2). The CRC32 stored in each archive is the
oracle: the handlers warn on a mismatch and these tests assert there is none. A test-only encoder
(tests/ppmd7_encoder.py) drives the same model with tiny memory to reach the restart / glue / shrink paths.
"""

from __future__ import annotations

import os
import random
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from ppmd7_encoder import Encoder  # noqa: E402

from firmbom.extract import ppmd7  # noqa: E402
from firmbom.extract.base import BlobStore, ExtractContext, Limits  # noqa: E402
from firmbom.extract.handlers.rar import Rar  # noqa: E402
from firmbom.extract.handlers.sevenzip import SevenZip  # noqa: E402
from firmbom.extract.rar15 import Rar15  # noqa: E402
from firmbom.extract.rarlz import RarError  # noqa: E402

FIX = Path(__file__).parent / "fixtures" / "ppmd"
RARFIX = Path(__file__).parent / "fixtures" / "rar"


def _run(handler, path: Path):
    ctx = ExtractContext(BlobStore(path.parent / ("_blobs_" + path.name)), Limits(), path.parent)
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        m = handler.probe(f, 0, size)
    assert m is not None
    handler.extract(path, 0, m.length, ctx, m)
    return ctx


def _work(tmp_path: Path, name: str, src: Path = FIX) -> Path:
    p = tmp_path / name
    p.write_bytes((src / name).read_bytes())
    return p


def _content(ctx, rel: str) -> bytes:
    return ctx.store.path(ctx.entries[rel].sha256).read_bytes()


# ----------------------------------------------------------------------------------------------- 7z
def test_7z_ppmd(tmp_path):
    ctx = _run(SevenZip(), _work(tmp_path, "test_read_format_7zip_ppmd.7z"))
    data = _content(ctx, "ppmd_test.txt")
    assert len(data) == 102400 and data.startswith(b"<!DOCTYPE HTML")
    assert not ctx.warnings  # includes the CRC32 check


def test_7z_ppmd_small_block_and_bcj(tmp_path):
    ctx = _run(SevenZip(), _work(tmp_path, "test_read_format_7zip_ppmd_small_block.7z"))
    assert sorted(ctx.entries) == ["test0.dat", "test1.dat", "test2.dat", "test3.dat"]
    assert not ctx.warnings
    ctx = _run(SevenZip(), _work(tmp_path, "test_read_format_7zip_ppmd_bcj.7z"))
    assert ctx.entries["ppmd-bcj.bin"].size == 2000
    assert not ctx.warnings


def test_7z_ppmd_huge_model_is_reported_not_allocated(tmp_path):
    ctx = _run(SevenZip(), _work(tmp_path, "test_read_format_7zip_ppmd_oom.7z"))
    assert ctx.entries["ppmd_test.txt"].kind == "other"
    assert any("PPMd model memory" in w for w in ctx.warnings)


def test_7z_ppmd_with_unavailable_filter_is_reported(tmp_path):
    import lzma
    ctx = _run(SevenZip(), _work(tmp_path, "test_read_format_7zip_ppmd_arm64.7z"))
    if hasattr(lzma, "FILTER_ARM64"):
        assert not ctx.warnings
    else:
        assert ctx.entries["ppmd-arm64.bin"].kind == "other"
        assert any("not decoded" in w for w in ctx.warnings)


# ----------------------------------------------------------------------------------------------- RAR 3.x PPM
def test_rar3_ppmd_blocks(tmp_path):
    ctx = _run(Rar(), _work(tmp_path, "test_read_format_rar_compress_best.rar"))
    html = _content(ctx, "LibarchiveAddingTest.html")
    assert len(html) == 20111 and html.startswith(b"<!DOCTYPE HTML")
    assert _content(ctx, "testdir/LibarchiveAddingTest.html") == html
    assert not ctx.warnings  # includes the CRC32 check of every PPM-coded member


def test_rar3_ppmd_lz_conversion_big_sample():
    """176 KB archive (over the fixture size limit): LZ <-> PPM block switches, escape codes 4 and 5; 241 MB out."""
    p = Path(r"D:\firmbom-work\fmt-samples\ppmd\libarchive\test_read_format_rar_ppmd_lzss_conversion.rar")
    if not p.exists():
        pytest.skip("sample not present")
    ctx = _run(Rar(), p)
    assert ctx.entries["ppmd_lzss_conversion_test.txt"].size == 241647978
    assert not ctx.warnings


def test_rar3_ppmd_memory_above_the_cap_is_reported(tmp_path):
    p = _work(tmp_path, "test_read_format_rar_compress_best.rar")
    from firmbom.extract.handlers import rar as rarmod
    blob = bytearray(p.read_bytes())
    with open(p, "rb") as f:
        mem = rarmod.parse_volume(f, p, 0, len(blob)).members[0]
    j = mem.frags[0][1]  # first data byte: PPM flag, reset bit, then the model size in MiB minus one
    assert blob[j] & 0xA0 == 0xA0 and blob[j + 1] == 24  # 25 MiB model
    ctx0 = _run(Rar(), p)
    assert not ctx0.warnings
    blob[j + 1] = 0xFF  # 256 MiB
    p.write_bytes(bytes(blob))
    ctx = _run(Rar(), p)
    assert ctx.entries["LibarchiveAddingTest.html"].kind == "other"
    assert any("PPMd model memory" in w for w in ctx.warnings)


@pytest.mark.parametrize("name", ["test_read_format_rar_ppmd_use_after_free.rar",
                                  "test_read_format_rar_ppmd_use_after_free2.rar"])
def test_rar3_ppmd_hostile_samples_do_not_crash(tmp_path, name):
    ctx = _run(Rar(), _work(tmp_path, name))
    assert ctx.warnings or ctx.entries


def test_rar3_ppmd_corrupt_data_is_reported_not_raised(tmp_path):
    p = _work(tmp_path, "test_read_format_rar_compress_best.rar")
    blob = bytearray(p.read_bytes())
    rng = random.Random(3)
    for _ in range(40):
        blob[rng.randrange(120, len(blob) - 60)] ^= 1 << rng.randrange(8)
    p.write_bytes(bytes(blob))
    _run(Rar(), p)  # must finish; mismatches are warnings


# ----------------------------------------------------------------------------------------------- model, directly
def _roundtrip(data: bytes, order: int, mem: int) -> int:
    e = Encoder(order, mem)
    for b in data:
        e.encode(b)
    enc = e.finish()
    assert ppmd7.decode_7z(enc, len(data), order, mem) == data
    return len(enc)


@pytest.mark.parametrize("order,mem", [(2, 2048), (6, 3000), (8, 8192), (16, 2048), (32, 40000), (64, 3000),
                                       (4, 1 << 20)])
def test_model_roundtrip_with_restarts(order, mem):
    rng = random.Random(order * 7919 + mem)
    text = Path(ppmd7.__file__).read_bytes()
    chunks = [text[:6000], bytes(rng.choice(b"abc\x00\xff") for _ in range(6000)),
              bytes(rng.randrange(256) for _ in range(4000)), text[3000:9000] * 2]
    _roundtrip(b"".join(chunks), order, mem)


def test_model_compresses_text():
    text = Path(ppmd7.__file__).read_bytes()[:20000]
    assert _roundtrip(text, 6, 1 << 24) < len(text) // 3


def test_decoder_rejects_bad_parameters_and_bad_streams():
    with pytest.raises(ppmd7.PpmdError):
        ppmd7.Ppmd7(1, 1 << 20)
    with pytest.raises(ppmd7.PpmdError):
        ppmd7.Ppmd7(6, 100)
    with pytest.raises(ppmd7.PpmdTooBig):
        ppmd7.Ppmd7(6, 1 << 30)
    with pytest.raises(ppmd7.PpmdError):
        ppmd7.decode_7z(b"\x01\x00\x00\x00\x00", 10, 6, 1 << 16)  # first byte must be zero
    with pytest.raises(ppmd7.PpmdTruncated):
        ppmd7.decode_7z(b"\x00\x00", 10, 6, 1 << 16)


def test_decoder_on_garbage_is_bounded_and_raises_only_ppmd_errors():
    rng = random.Random(11)
    t0 = time.time()
    for i in range(12):
        data = b"\0" + bytes(rng.randrange(256) for _ in range(3000))
        try:
            out = ppmd7.decode_7z(data, 20000, rng.choice([2, 6, 16]), rng.choice([2048, 1 << 16]))
            assert len(out) == 20000
        except ppmd7.PpmdError:
            pass
    assert time.time() - t0 < 60


def test_decoder_truncated_stream_raises():
    text = Path(ppmd7.__file__).read_bytes()[:3000]
    e = Encoder(6, 1 << 20)
    for b in text:
        e.encode(b)
    enc = e.finish()
    with pytest.raises(ppmd7.PpmdError):
        ppmd7.decode_7z(enc[: len(enc) // 2], len(text), 6, 1 << 20)


def test_decode_throughput_is_reported(capsys):
    text = (Path(ppmd7.__file__).read_bytes() + Path(ppmd7.__file__).with_name("rarlz.py").read_bytes())[:60000]
    e = Encoder(6, 1 << 24)
    for b in text:
        e.encode(b)
    enc = e.finish()
    t = time.process_time()
    assert ppmd7.decode_7z(enc, len(text), 6, 1 << 24) == text
    dt = time.process_time() - t
    with capsys.disabled():
        print(f"\nPPMd decode: {len(text) / dt / 1000:.0f} KB/s CPU on {len(text)} bytes of source text")
    assert len(text) / dt > 10_000  # a sanity floor, not the target


# ----------------------------------------------------------------------------------------------- RAR 1.5
def test_rar15_compressed_member(tmp_path):
    ctx = _run(Rar(), _work(tmp_path, "rar15-comment.rar", RARFIX))
    assert _content(ctx, "FILE1.TXT") == b"foooo\r\n"
    assert _content(ctx, "FILE2.TXT") == b"baaaar\r\n"
    assert not ctx.warnings


def test_rar15_garbage_is_bounded_and_raises_only_rar_errors():
    rng = random.Random(1)
    for _ in range(150):
        d = bytes(rng.randrange(256) for _ in range(rng.randint(20, 2000)))
        try:
            Rar15().unpack(d, rng.randint(1, 4000), False, 1 << 20)
        except RarError:
            pass


def test_rar15_size_over_budget_is_refused():
    with pytest.raises(RarError):
        Rar15().unpack(b"\0" * 64, 1 << 21, False, 1 << 20)
    assert os  # keep the import used
