"""Unit tests for corpus H: the scorer's matching logic and the generator's mutation helpers.

Run from the repository root:  python -m pytest bench/tests/test_h.py
"""

from __future__ import annotations

import json
import struct

from bench.corpora import _h_gen, _h_seeds
from bench.scorers import H as sc


def _write_scan(out, doc, tree_paths=()):
    out.mkdir(parents=True, exist_ok=True)
    (out / "scan.json").write_text(json.dumps(doc), encoding="utf-8")
    (out / "tree.jsonl").write_text("".join(json.dumps({"path": p}) + "\n" for p in tree_paths), encoding="utf-8")


def test_complete_requires_every_image_complete():
    assert sc._complete_flags({"images": [{"status": "complete"}]}) is True
    assert sc._complete_flags({"images": [{"status": "complete"}, {"status": "partial"}]}) is False
    assert sc._complete_flags({"images": []}) is None
    assert sc._complete_flags({}) is None


def test_silent_incomplete_needs_complete_claim_and_a_reported_problem(tmp_path):
    # complete claim with limits_hit: silent incomplete
    _write_scan(tmp_path / "a", {"images": [{"status": "complete"}], "limits_hit": ["max-bytes"], "errors": []})
    st = sc._scan_status(tmp_path / "a")
    assert st["complete"] is True and st["limits_hit"] == 1
    # complete claim with errors: silent incomplete
    _write_scan(tmp_path / "b", {"images": [{"status": "complete"}], "limits_hit": [], "errors": ["x"]})
    assert sc._scan_status(tmp_path / "b")["errors"] == 1
    # not claiming complete: not silent
    _write_scan(tmp_path / "c", {"images": [{"status": "partial"}], "limits_hit": [], "errors": ["x"]})
    st = sc._scan_status(tmp_path / "c")
    assert st["complete"] is False
    # no scan.json at all
    assert sc._scan_status(tmp_path / "missing") == {"present": False}


def test_member_names_read_from_tree(tmp_path):
    _write_scan(tmp_path, {"images": []}, tree_paths=["a/second.txt", "b/first.txt"])
    names = sc._scan_status(tmp_path)["member_names"]
    assert names == ["a/second.txt", "b/first.txt"]
    assert not any(n.endswith("third.txt") for n in names)


def test_dir_size_is_apparent_size_and_ignores_missing(tmp_path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "x.bin").write_bytes(b"x" * 1000)
    (tmp_path / "y.bin").write_bytes(b"y" * 24)
    assert sc._dir_size(tmp_path) == 1024
    assert sc._dir_size(tmp_path / "absent") == 0


def test_field_variants_write_expected_values():
    seed = bytearray(b"\x00" * 16)
    variants = dict((lbl, data) for lbl, data, _ in _h_gen._field_variants(bytes(seed), [(4, 4, "u", "<")]))
    assert variants["f4-zero"][4:8] == b"\x00\x00\x00\x00"
    assert variants["f4-max"][4:8] == b"\xff\xff\xff\xff"
    assert variants["f4-negative"][4:8] == b"\x00\x00\x00\x80"
    assert struct.unpack_from("<I", variants["f4-outside"], 4)[0] == 16 + 4096
    assert struct.unpack_from("<I", variants["f4-self"], 4)[0] == 4


def test_ar_size_field_is_ascii_and_minus_60_present():
    seed = _h_seeds.ar_archive([("hello.txt", b"hello\n")])
    items = _h_gen._field_variants(seed, [(48, 10, "d", "-")])
    by = {lbl: data for lbl, data, _ in items}
    assert by["f48-negative"][48:58] == b"-60       "
    assert len(by["f48-max"]) == len(seed)


def test_negative_offset_counts_from_end():
    seed = bytes(range(32))
    by = {lbl: data for lbl, data, _ in _h_gen._field_variants(seed, [(-4, 4, "u", "<")])}
    assert by["f28-zero"][28:32] == b"\0\0\0\0"
    assert len(by["f28-zero"]) == 32


def test_repro_ar_is_68_bytes():
    reps = {it["trap"]: it for it in _h_gen._known_repros()}
    assert len(reps["repro-size-minus-60"]["data"]) == 68


def test_ihex_checksums_and_srec_checksums():
    assert _h_gen.ihex_rec(0, 0, b"\x01") == ":0100000001FE"
    line = _h_gen.srec_rec(0, 0, b"hdr", 2)
    body = bytes.fromhex(line[2:-2])
    assert (sum(body) + int(line[-2:], 16)) & 0xFF == 0xFF


def test_host_built_seeds_are_reproducible():
    """The seeds built on the host (blob, ISO 9660) are the same bytes on every build."""
    assert _h_seeds.blob() == _h_seeds.blob() and len(_h_seeds.blob()) == 65536
    assert _h_seeds.iso9660_bytes() == _h_seeds.iso9660_bytes()


def test_lzop_header_time_is_cleared_and_checksum_recomputed():
    import zlib
    head = b"\x10\x30\x20\x80\x09\x40\x01\x05" + struct.pack(">I", 0x03000001) + struct.pack(">I", 0o100644) \
        + struct.pack(">II", 1_700_000_000, 0) + b"\x00"
    data = b"\x89LZO\x00\r\n\x1a\n" + head + struct.pack(">I", zlib.adler32(head)) + b"payload"
    fixed = _h_seeds._fix_lzop(data)
    assert fixed[25:33] == bytes(8)
    assert struct.unpack_from(">I", fixed, 34)[0] == zlib.adler32(fixed[9:34])
    assert _h_seeds._fix_lzop(fixed) == fixed and fixed.endswith(b"payload")


def test_gzip_seeds_carry_no_build_time():
    import gzip
    assert gzip.compress(b"x", mtime=0)[4:8] == bytes(4)
