"""Budgets: every limit is one Budget, checked in one place; a budget hit makes the scan partial and names the budget.

All data is built at run time from invented "Acme" content.
"""

import bz2
import gzip
import io
import lzma
import zipfile

import pytest

from firmbom.extract import worker
from firmbom.extract.base import Budget, BlobStore, ExtractContext, LimitExceeded, Limits
from firmbom.extract.engine import Extractor
from firmbom.scan import scan

MIB = 1 << 20
RATIO_LIMITS = Limits(max_ratio=4.0, ratio_floor_bytes=MIB)  # small output allowance: a bomb is cheap to build
ZEROS = bytes(8 * MIB)  # compresses far beyond 4:1 with every codec below


def _stream(codec: str, data: bytes) -> bytes:
    if codec == "gzip":
        return gzip.compress(data)
    if codec == "bz2":
        return bz2.compress(data)
    if codec == "xz":
        return lzma.compress(data, format=lzma.FORMAT_XZ)
    if codec == "lzma":
        return lzma.compress(data, format=lzma.FORMAT_ALONE)
    if codec == "zstd":
        import zstandard

        return zstandard.ZstdCompressor().compress(data)
    raise ValueError(codec)


def _codec_name(codec: str) -> str:
    return {"gzip": "gz", "bz2": "bz2", "xz": "xz", "lzma": "lzma", "zstd": "zst"}[codec]


def _has_zstd() -> bool:
    try:
        import zstandard  # noqa: F401
    except ImportError:
        return False
    return True


CODECS = [pytest.param(c, marks=pytest.mark.skipif(c == "zstd" and not _has_zstd(), reason="zstandard missing"))
          for c in ("gzip", "bz2", "xz", "lzma", "zstd")]


# ------------------------------------------------------------------------------------- the Budget object
def test_ratio_cap_is_the_larger_of_the_floor_and_the_ratio():
    limits = Limits(max_ratio=2000.0, ratio_floor_bytes=64 * MIB)
    assert Budget(limits).ratio_cap(None) is None
    assert Budget(limits).ratio_cap(100) == 64 * MIB  # small source: the floor
    assert Budget(limits).ratio_cap(64 * 1024) == 64 * 1024 * 2000  # large source: the ratio


def test_a_violation_names_its_budget_and_value():
    budget = Budget(Limits(max_ratio=2.0, ratio_floor_bytes=100), source_length=10)
    assert budget.output_limit() == (100, "ratio")
    with pytest.raises(LimitExceeded, match="ratio guard of 100 bytes") as info:
        budget.charge("output", 101)
    assert info.value.budget == "ratio" and info.value.limit == 100
    assert budget.within("output", 100) and not budget.within("output", 101)


def test_container_output_budget_is_checked_before_a_file_is_stored(tmp_path):
    ctx = ExtractContext(BlobStore(tmp_path / "blobs"), Limits(), tmp_path, budget_bytes=10)
    ctx.add_file("a", b"x" * 10)
    with pytest.raises(LimitExceeded, match="max_total_bytes of 10") as info:
        ctx.add_file("b", b"y" * 11)
    assert info.value.budget == "max_total_bytes" and info.value.limit == 10
    assert ctx.bytes_written == 10 and ctx.budget_bytes == 10


# ------------------------------------------------------------------------- ratio guard on every codec
@pytest.mark.parametrize("codec", CODECS)
@pytest.mark.parametrize("isolate", [True, False], ids=["worker", "in-process"])
def test_single_stream_bomb_is_stopped_and_the_scan_is_partial(tmp_path, codec, isolate):
    src = tmp_path / f"bomb.{_codec_name(codec)}"
    src.write_bytes(_stream(codec, ZEROS))
    res = scan(src, tmp_path / "w", limits=RATIO_LIMITS, isolate=isolate)
    assert res.info["scan_status"] == "partial"
    assert "ratio" in res.info["scan_status_reasons"]
    assert any("ratio guard" in h for h in res.tree.stats.limits_hit), res.tree.stats.limits_hit
    # nothing past the allowance was stored
    assert all(n.size <= MIB for n in res.tree.nodes if n.kind == "file")


@pytest.mark.parametrize("codec", CODECS)
def test_ratio_stop_is_the_same_in_the_worker_and_in_process(tmp_path, codec):
    src = tmp_path / f"bomb.{_codec_name(codec)}"
    src.write_bytes(_stream(codec, ZEROS))
    worker_tree = Extractor(tmp_path / "w1", limits=RATIO_LIMITS).scan(src)
    local_tree = Extractor(tmp_path / "w2", limits=RATIO_LIMITS, isolate=False).scan(src)
    assert sorted(worker_tree.stats.limits_hit) == sorted(local_tree.stats.limits_hit)
    assert [(n.path, n.size, n.kind) for n in worker_tree.nodes] == [(n.path, n.size, n.kind)
                                                                     for n in local_tree.nodes]


def test_isolated_worker_enforces_the_ratio_from_its_job(tmp_path):
    src = tmp_path / "bomb.gz"
    src.write_bytes(gzip.compress(ZEROS))
    job = {"handler": "gzip", "src": str(src), "offset": 0, "length": None, "info": {}, "fmt": "gzip",
           "store": str(tmp_path / "blobs"), "workdir": str(tmp_path / "tmp"),
           "limits": RATIO_LIMITS.__dict__, "budget": 1 << 40, "source_length": src.stat().st_size}
    out = worker.run_job(job)
    assert out["limit"] and "ratio guard" in out["limit"]
    assert out["entries"] == []


def test_zip_member_over_the_ratio_is_rejected_and_a_small_one_is_kept(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("acme/small.bin", bytes(MIB // 2))  # ratio above 4:1, but under the 1 MiB floor
        zf.writestr("acme/large.bin", bytes(4 * MIB))  # over the floor and the ratio
    src = tmp_path / "pkg.zip"
    src.write_bytes(buf.getvalue())
    tree = Extractor(tmp_path / "w", limits=RATIO_LIMITS).scan(src)
    names = {n.path.rsplit("/", 1)[-1] for n in tree.nodes if n.kind == "file"}
    assert "small.bin" in names and "large.bin" not in names
    warnings = [w for n in tree.nodes for w in n.meta.get("warnings", [])]
    assert any("large.bin" in w and "ratio budget" in w for w in warnings), warnings


# ----------------------------------------------------------- the floor keeps zero-filled images whole
def test_zero_filled_image_under_the_floor_extracts_fully(tmp_path):
    image = bytes(32 * MIB)
    data = lzma.compress(image, format=lzma.FORMAT_XZ)
    assert len(data) * 2000 < len(image)  # the ratio alone would refuse it: only the floor lets it through
    src = tmp_path / "system.img.xz"
    src.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(src)
    out = [n for n in tree.nodes if n.kind == "file" and n.path.endswith("/system.img")]
    assert len(out) == 1 and out[0].size == len(image)
    assert not any("ratio" in h for h in tree.stats.limits_hit)


# ------------------------------------------------------------------------------ nesting depth
def test_nesting_deeper_than_max_depth_stops_with_a_depth_reason(tmp_path):
    data = b"Acme field log\n" * 20
    for _ in range(3):
        data = gzip.compress(data)
    src = tmp_path / "nested.gz"
    src.write_bytes(data)
    res = scan(src, tmp_path / "w", limits=Limits(max_depth=2), isolate=False)
    assert res.info["scan_status"] == "partial"
    assert any("max_depth 2 reached" in h for h in res.tree.stats.limits_hit), res.tree.stats.limits_hit
    assert any(n.meta.get("unextracted") == "maximum nesting depth reached" for n in res.tree.nodes)


# ------------------------------------------------------------------------------------- probe budget
def test_probe_count_limit_is_recorded_and_partial(tmp_path):
    # no format at offset 0; many gzip magics inside, each one a probe while carving
    blob = b"\xaa" * 16 + b"".join(b"\x1f\x8b\x08junk!" + b"x" * 20 for _ in range(40))
    src = tmp_path / "blob.bin"
    src.write_bytes(blob)
    res = scan(src, tmp_path / "w", limits=Limits(max_probes_per_file=10), isolate=False)
    assert res.info["scan_status"] == "partial"
    assert any("max_probes_per_file of 10" in h for h in res.tree.stats.limits_hit), res.tree.stats.limits_hit
    assert "max_probes_per_file" in res.tree.nodes[0].meta["partial"]
