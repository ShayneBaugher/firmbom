"""``Zip.measure`` for zip64 archives that start after offset 0 (``archives.py``)."""

from __future__ import annotations

import io
import json
import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.archives import Zip

FIX = Path(__file__).parent / "fixtures" / "eng3" / "unblob"
EXPECTED = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))
ZIP64 = (FIX / "colors_garbage.zip").read_bytes()[1024:]  # a zip64 archive of 457 bytes, two members


def noise(n: int, seed: int) -> bytes:
    rnd = random.Random(seed)
    return bytes(rnd.randrange(256) for _ in range(n))


def measure(data: bytes, offset: int):
    return Zip().measure(io.BytesIO(data), offset, len(data))


def test_the_archive_itself_measures_to_its_length():
    assert len(ZIP64) == 457
    assert measure(ZIP64, 0) == 457


def test_zip64_behind_a_header_and_before_a_tail_is_measured():
    for hdr in (1, 100, 5000):
        blob = noise(hdr, hdr) + ZIP64 + noise(3000, 9)
        assert measure(blob, hdr) == 457


def test_two_archives_in_a_row_each_end_at_their_own_record():
    blob = ZIP64 + noise(10, 1) + ZIP64
    assert measure(blob, 0) == 457
    assert measure(blob, 467) == 457


def test_a_locator_that_names_another_record_is_refused():
    bad = bytearray(noise(64, 3) + ZIP64)
    loc = bytes(bad).rfind(b"PK\x06\x07")
    struct.pack_into("<Q", bad, loc + 8, struct.unpack_from("<Q", bad, loc + 8)[0] + 4)
    assert measure(bytes(bad), 64) is None


def test_a_cut_zip64_archive_is_not_measured():
    assert measure(noise(64, 3) + ZIP64[:-30], 64) is None  # the end record is gone
    assert measure(noise(64, 3) + ZIP64[:300], 64) is None


def test_a_directory_that_does_not_end_where_the_zip64_record_begins_is_refused():
    bad = bytearray(ZIP64)
    rec = bytes(bad).rfind(b"PK\x06\x06")
    size = struct.unpack_from("<Q", bad, rec + 40)[0]
    struct.pack_into("<Q", bad, rec + 40, size + 1)
    assert measure(bytes(bad), 0) is None


def test_the_engine_opens_a_zip64_archive_with_a_tail(tmp_path):
    src = tmp_path / "in.bin"
    src.write_bytes(noise(512, 5) + ZIP64 + noise(4000, 6))
    tree = Extractor(tmp_path / "w", isolate=False).scan(src)
    zips = [n for n in tree.nodes if n.fmt == "zip"]
    assert len(zips) == 1 and zips[0].size == 457 and zips[0].meta["offset"] == 512
    shas = {n.sha256 for n in tree.nodes if n.kind == "file"}
    for sha in EXPECTED["colors_garbage.zip"].values():
        assert sha in shas
    assert not zips[0].meta.get("warnings")
