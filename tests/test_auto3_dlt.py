"""AUTOSAR DLT log files (auto3_dlt). acme.dlt is written by a small script from the DLT layout and read back by
dlt-convert (dlt-tools 2.18.10) in WSL as the independent reader (see fixtures README)."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.auto3_dlt import verbose_text

FIX = Path(__file__).parent / "fixtures" / "auto3"


def run(tmp_path: Path, data: bytes, name: str = "x.dlt"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def kid(t, name: str):
    return next(n for n in t.nodes if n.path.rsplit("/", 1)[-1] == name)


def test_log_text_apps_and_counts(tmp_path):
    t = run(tmp_path, (FIX / "acme.dlt").read_bytes())
    info = t.nodes[0].meta["format_info"]
    assert t.nodes[0].fmt == "dlt" and info["dlt_messages"] == 3 and info["dlt_ecus"] == ["ECU1"]
    assert info["dlt_first_time"] == 1700000000 and info["dlt_last_time"] == 1700000002
    assert t.blob_path(kid(t, "apps.txt")).read_text().splitlines() == ["ECU1\tNAV\tMAIN\t2", "ECU1\tSYS\tJOUR\t1"]
    assert t.blob_path(kid(t, "log.txt")).read_text().splitlines() == [
        "1700000000\tECU1\tSYS\tJOUR\tinfo\tBooted firmware version 7",
        "1700000001\tECU1\tNAV\tMAIN\twarn\tmap update failed with code 42",
        "1700000002\tECU1\tNAV\tMAIN\tdebug\tAcme Nav 4.2.1 started"]


def test_truncated_file_keeps_whole_messages(tmp_path):
    raw = (FIX / "acme.dlt").read_bytes()
    t = run(tmp_path, raw[:len(raw) - 7])
    assert t.nodes[0].fmt == "dlt" and t.nodes[0].meta["format_info"]["dlt_messages"] == 2
    assert any("does not parse" in w for w in t.nodes[0].meta["warnings"])


def test_absurd_length_and_lookalikes(tmp_path):
    raw = bytearray((FIX / "acme.dlt").read_bytes())
    struct.pack_into(">H", raw, 16 + 2, 60000)  # first message claims 60 KB
    t = run(tmp_path / "a", bytes(raw))
    assert t.nodes[0].fmt != "dlt"
    t = run(tmp_path / "b", b"DLT\x01" + bytes((i * 29 + 5) & 255 for i in range(3000)), "r.dlt")
    assert t.nodes[0].fmt != "dlt"


def test_non_string_arguments_end_the_text():
    payload = struct.pack("<IH", 0x200, 3) + b"ab\0" + struct.pack("<I", 0x20) + b"\0" * 4 + struct.pack("<IH", 0x200, 2) + b"x\0"
    assert verbose_text(payload, 3, False) == "ab"
