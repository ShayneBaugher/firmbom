"""Round 6, u6/real: coreboot payloads (``cbfs-payload``): segment tables, LZMA and LZ4 segments, hostile input."""

from __future__ import annotations

import gzip
import hashlib
import lzma
import os
import struct
from pathlib import Path

from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "real6"
SEG = struct.Struct(">4sIIQII")
CODE_SHA = "1e52f6edfc4b13ca354587117c6d10b66dad15ba26b2402f625a02ce800c706a"
DATA_SHA = "5bfe0ab94b92976a36e947880c2b39b37c135c0a53be29df6bf2117ded7e92b4"


def _scan(tmp_path: Path, data: bytes, name: str = "payload.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}, r.tree.nodes[0]


def _payload(segments, entry: int = 0x100000) -> bytes:
    """A payload from (type, compression, load, stored_bytes, mem_len) tuples, the table first."""
    table_len = (len(segments) + 1) * SEG.size
    body, rows = b"", []
    for t, comp, load, stored, mem in segments:
        if t == b"BSS ":
            rows.append(SEG.pack(t, 0, 0, load, 0, mem))
            continue
        rows.append(SEG.pack(t, comp, table_len + len(body), load, len(stored), mem))
        body += stored
    rows.append(SEG.pack(b"ENTR", 0, 0, entry, 0, 0))
    return b"".join(rows) + body


def _lzma(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_ALONE)


def test_cbfstool_payloads_open_with_the_bytes_cbfstool_was_given(tmp_path: Path):
    rom = gzip.decompress((FIX / "cbfs-payloads.rom.gz").read_bytes())  # cbfstool create + add-flat-binary (lzma, lz4)
    r, nodes, root = _scan(tmp_path, rom, "t.rom")
    assert root.fmt == "cbfs"
    assert nodes["fallback/payload"].fmt == "cbfs-payload"
    assert nodes["payload.lz4"].fmt == "cbfs-payload"
    assert nodes["fallback/payload/seg-0-code-0x1000000.bin"].sha256 == CODE_SHA  # LZMA segment
    assert nodes["payload.lz4/seg-0-code-0x2000000.bin"].sha256 == DATA_SHA  # LZ4 frame segment
    assert nodes["fallback/payload"].meta["format_info"]["entry_point"] == 0x1000000
    assert not r.tree.stats.limits_hit and not r.tree.stats.errors
    assert not any(n.meta.get("warnings") for n in r.tree.nodes)


def test_segments_bss_and_entry_are_recorded(tmp_path: Path):
    code = os.urandom(0) + bytes(range(200)) * 8
    data = b"Acme data " * 50
    pl = _payload([(b"CODE", 1, 0x200000, _lzma(code), len(code)), (b"DATA", 0, 0x300000, data, len(data)),
                   (b"BSS ", 0, 0x400000, b"", 0x1000)], entry=0x200010)
    r, nodes, root = _scan(tmp_path, pl)
    assert root.fmt == "cbfs-payload" and root.extracted
    assert hashlib.sha256(code).hexdigest() == nodes["seg-0-code-0x200000.bin"].sha256
    assert nodes["seg-1-data-0x300000.bin"].size == len(data)
    assert root.meta["format_info"]["entry_point"] == 0x200010
    assert {"type": "bss", "load_address": 0x400000, "memory_bytes": 0x1000} in root.meta["format_info"]["segments"]


def test_a_damaged_lzma_segment_is_kept_stored_with_a_warning(tmp_path: Path):
    code = bytes(range(256)) * 20
    stored = bytearray(_lzma(code))
    stored[20:60] = bytes(40)
    r, nodes, root = _scan(tmp_path, _payload([(b"CODE", 1, 0x1000, bytes(stored), len(code))]))
    assert "seg-0-code-0x1000.bin.compressed" in nodes
    assert not any(p.endswith("code-0x1000.bin") for p in nodes)
    assert any("segment 0" in w for w in root.meta["warnings"])


def test_a_segment_that_decodes_to_the_wrong_length_is_not_emitted(tmp_path: Path):
    code = bytes(range(256)) * 20
    r, nodes, root = _scan(tmp_path, _payload([(b"CODE", 1, 0x1000, _lzma(code), len(code) + 7)]))
    assert "seg-0-code-0x1000.bin.compressed" in nodes
    assert any("segment 0" in w for w in root.meta["warnings"])


def test_text_that_starts_with_code_is_not_a_payload(tmp_path: Path):
    r, nodes, root = _scan(tmp_path, b"CODE of conduct\n" * 200)
    assert root.fmt != "cbfs-payload"


def test_random_and_truncated_tables_are_not_payloads(tmp_path: Path):
    r, nodes, root = _scan(tmp_path, b"CODE" + os.urandom(4000))
    assert root.fmt != "cbfs-payload"
    good = _payload([(b"CODE", 0, 0x1000, b"A" * 100, 100)])
    r, nodes, root = _scan(tmp_path, good[:SEG.size + 10], "cut.bin")  # the ENTR row is cut
    assert root.fmt != "cbfs-payload"


def test_a_segment_past_the_end_of_the_file_is_not_a_payload(tmp_path: Path):
    good = bytearray(_payload([(b"CODE", 0, 0x1000, b"A" * 100, 100)]))
    good = bytes(good[:-60])  # the stored bytes are cut short
    r, nodes, root = _scan(tmp_path, good)
    assert root.fmt != "cbfs-payload"


def test_an_absurd_decoded_size_is_not_decoded(tmp_path: Path):
    bomb = _lzma(bytes(1 << 20))
    pl = _payload([(b"CODE", 1, 0x1000, bomb, 0xFFFFFFF0)])
    r, nodes, root = _scan(tmp_path, pl)
    assert "seg-0-code-0x1000.bin.compressed" in nodes
    assert any("table says" in w or "over the limit" in w for w in root.meta["warnings"])
