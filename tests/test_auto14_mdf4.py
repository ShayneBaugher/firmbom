"""MDF 4 variable-length (##SD) channels: entries counted per channel and compared with the record count."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto14" / "mdf"


def vlsd(tmp: Path, data: bytes):
    p = tmp / "x.mf4"
    p.write_bytes(data)
    t = Extractor(tmp / "w").scan(p)
    for n in t.nodes:
        if n.path == "x.mf4/vlsd.txt":
            rows = [r.split("\t") for r in t.blob_path(n).read_text(encoding="utf8").splitlines()]
            return [dict(zip(rows[0], r)) for r in rows[1:]]
    return None


@pytest.mark.parametrize("name", ["vlsd_4.10.mf4", "vlsd_4.20.mf4"])
def test_sd_entries_equal_asammdf_samples(tmp_path, name):
    rows = vlsd(tmp_path, (FIX / name).read_bytes())
    assert [r["channel"] for r in rows] == ["TextCh", "Blob"]
    for r in rows:  # asammdf 8.8.35 reads 7 samples from each of them
        assert (r["entries"], r["declared_records"], r["status"]) == ("7", "7", "verified")
        assert r["shortest"] == r["longest"] == "300" and r["stored_bytes"] == str(7 * 304)


def test_broken_entry_length_is_reported(tmp_path):
    d = bytearray((FIX / "vlsd_4.20.mf4").read_bytes())
    i = d.index(b"##SD")
    struct.pack_into("<I", d, i + 24, 299)  # first entry no longer ends where the next one starts
    rows = vlsd(tmp_path, bytes(d))
    assert rows[0]["status"] != "verified"
    struct.pack_into("<I", d, i + 24, 10 ** 9)
    assert vlsd(tmp_path, bytes(d))[0]["status"] == "damaged entry stream"


def test_cut_file_does_not_count(tmp_path):
    d = (FIX / "vlsd_4.20.mf4").read_bytes()
    i = d.index(b"##SD")
    rows = vlsd(tmp_path, d[:i + 500])
    assert rows is None or all(r["status"].startswith("not counted") for r in rows)