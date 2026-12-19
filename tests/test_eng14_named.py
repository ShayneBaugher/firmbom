"""Round 14 engine lane: a file whose own layout validated (a named leaf) is not also searched for a byte-swapped image
or a raw stream: the name is attached to the file, and the file has no invented members."""

from __future__ import annotations

import io
import random
import struct
import zipfile
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.salvage import transform as tf

FIX = Path(__file__).parent / "fixtures" / "real12"


def _zip() -> bytes:
    for comment in (b"", b"x"):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_STORED) as z:
            z.writestr("a.txt", "hello world\n" * 40)
            z.writestr("b.txt", "second member\n" * 20)
            z.comment = comment
        if len(b.getvalue()) % 2 == 0:
            return b.getvalue()
    raise AssertionError


def terminfo(table: bytes, names: bytes = b"acme|test terminals\0") -> bytes:
    """A compiled terminfo entry (legacy format, no booleans, numbers or strings) with ``table`` as its string table."""
    assert len(names) % 2 == 0 and len(table) % 2 == 0
    return struct.pack("<6h", 0o432, len(names), 0, 0, 0, len(table)) + names + table


def scan(tmp: Path, data: bytes, name: str = "tinfo"):
    p = tmp / name
    p.write_bytes(data)
    return Extractor(tmp / "w", isolate=False).scan(p)


def test_a_terminfo_entry_holding_swapped_bytes_of_a_zip_stays_a_named_leaf(tmp_path):
    t = scan(tmp_path, terminfo(tf.swap(_zip(), 2)))
    assert len(t.nodes) == 1, [n.path for n in t.nodes]
    n = t.nodes[0]
    assert n.fmt == "data" and not n.extracted and "transform" not in n.meta
    assert n.meta["named_leaf"]["format"] == "terminfo-compiled" and n.meta["named_leaf"]["term"] == "acme"


def test_the_same_bytes_without_the_name_are_still_unswapped(tmp_path):
    # the transform search itself is unchanged: the same swapped zip behind an unknown header is found
    t = scan(tmp_path, random.Random(2).randbytes(256) + tf.swap(_zip(), 2), "blob.bin")
    assert any(n.meta.get("transform", {}).get("kind") == "byteswap" for n in t.nodes)


def test_real_terminfo_files_are_unchanged(tmp_path):
    for name in ("terminfo-linux", "terminfo-screen.xterm-256color"):
        t = scan(tmp_path, (FIX / name).read_bytes(), name)
        assert len(t.nodes) == 1 and t.nodes[0].meta["named_leaf"]["format"] == "terminfo-compiled"
        assert not t.stats.limits_hit


def test_many_small_named_files_leave_no_stream_search_note(tmp_path):
    # a table that looks like a raw deflate stream at 160 offsets: the search would stop at its decode cap
    notes = []
    for i, fill in enumerate((83, 99, 83)):
        t = scan(tmp_path, terminfo((bytes([fill]) * 39 + b"\x00") * 50), f"t{i}")
        assert t.nodes[0].meta["named_leaf"]["format"] == "terminfo-compiled"
        notes += [x for x in t.stats.limits_hit if "stream search stopped" in x]
    assert notes == []


def test_the_same_table_unnamed_still_reports_the_cap(tmp_path):
    t = scan(tmp_path, (bytes([83]) * 39 + b"\x00") * 50, "plain")
    assert any("stream search stopped" in x for x in t.stats.limits_hit)


def test_a_library_object_address_is_not_part_of_a_warning():
    from firmbom.extract.salvage import siblings
    w = ["ext directory unreadable: MagicError: <ext4.extent.ExtentHeader object at 0x0000022E151C2CA0> magic", "plain"]
    assert siblings.stable(w) == ["ext directory unreadable: MagicError: <ext4.extent.ExtentHeader> magic", "plain"]
