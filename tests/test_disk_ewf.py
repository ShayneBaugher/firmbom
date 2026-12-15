"""EWF images made by libewf's ewfacquire 20230212 from a 12 MiB ext4: E01 (encase6, deflate:best, one segment) and
a 3-segment SMART set (S01..S03, uncompressed): the raw rebuilt from the complete E01 must be byte-identical to the
source and its stored MD5 must verify; the S01 alone reports the missing segments."""

from __future__ import annotations

import lzma
import random

from firmbom.extract.handlers import disk_ewf as E
from test_fs_sparse import FIX, SparseImage, direct, from_bytes

SHA = (FIX / "disk.raw.sha256").read_text().split()[0]


def e01():
    return from_bytes((FIX / "ewf-e01.E01").read_bytes())


def smart(n):
    return from_bytes(lzma.decompress((FIX / f"ewf-smart.s0{n}.xz").read_bytes()))


def run(tmp_path, monkeypatch, img):
    return direct(tmp_path, E.Ewf(), img, monkeypatch, E)


def test_ewf_e01_rebuilds_the_source_disk(tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, e01())
    assert got["disk.raw"] == ("file", SHA) and not ctx.warnings
    info = ctx.meta["ewf"]
    assert info["complete"] and info["md5_verified"] is True and info["chunk_size"] == 32768
    assert info["case_number"] == "case1" and info["examiner"] == "examiner" and info["description"] == "Acme disk"


def test_ewf_first_segment_alone_reports_the_missing_segments(tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, smart(1))
    assert any("other segments" in w for w in ctx.warnings)
    assert ctx.entries["disk.raw"].size == 159 * 32768 and not ctx.meta["ewf"]["complete"]
    # the part it holds is the start of the source disk
    assert ctx.entries["disk.raw"].sha256 != SHA


def test_ewf_later_segment_alone_is_named_not_read(tmp_path, monkeypatch):
    ctx, got = run(tmp_path, monkeypatch, smart(2))
    assert got == {"ewf-volume": ("other", "")} and any("first segment" in w for w in ctx.warnings)


def test_ewf2_and_logical_evidence_are_named():
    for sig in (E.SIG2, E.SIG_L):
        img = SparseImage(4096)
        img.patch(0, sig + bytes(64))
        m = E.Ewf().probe(img, 0, 4096)
        assert m is not None and m.info["kind"] in ("ewf2", "logical")


def test_ewf_corrupt_chunk_is_zeroed_and_reported(tmp_path, monkeypatch):
    img = e01()
    img.patch(1866 + 76 + 300, b"\x5a\x5a\x5a")  # inside the compressed chunk data of the first chunks
    ctx, got = run(tmp_path, monkeypatch, img)
    assert any("checksum" in w for w in ctx.warnings) and got["disk.raw"][1] != SHA
    assert "md5_verified" not in ctx.meta["ewf"]


def test_ewf_stored_md5_mismatch_is_reported(tmp_path, monkeypatch):
    img = e01()
    # the hash section starts at 108873; its data begins 76 bytes later
    img.patch(108873 + 76, b"\x00" * 15 + b"\x01")
    ctx, got = run(tmp_path, monkeypatch, img)
    assert any("MD5" in w for w in ctx.warnings) and ctx.meta["ewf"]["md5_verified"] is False


def test_ewf_without_a_table_and_random_data_are_not_opened(tmp_path, monkeypatch):
    raw = (FIX / "ewf-e01.E01").read_bytes()
    cut = from_bytes(raw[:104465 + 40])  # table section cut off
    try:
        run(tmp_path, monkeypatch, cut)
        raise AssertionError("expected NotThisFormat")
    except Exception as ex:  # noqa: BLE001
        assert type(ex).__name__ == "NotThisFormat"
    rnd = random.Random(1)
    data = E.SIG + b"\x01\x01\x00\x00\x00" + bytes(rnd.getrandbits(8) for _ in range(5000))
    s = SparseImage(len(data))
    s.patch(0, data)
    assert E.Ewf().probe(s, 0, len(data)) is None
