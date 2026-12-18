"""CAN logs (auto12_canlog): BLF, ASC, TRC and candump. The expected per-id counts come from python-can's own readers
(fixtures/auto12/readback.json and public_readback.json, written by gen_logs.py in WSL; see the fixtures README)."""

from __future__ import annotations

import json
import random
import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto12"
REF = json.loads((FIX / "readback.json").read_text())
PUB = json.loads((FIX / "public_readback.json").read_text())


def run(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def table(t):
    node = next(n for n in t.nodes if n.path.endswith("/ids.txt"))
    out = {}
    for ln in t.blob_path(node).read_text().splitlines()[1:]:
        ch, cid, kind, cnt, dlc, _tx, fd = ln.split("\t")
        lo, _, hi = dlc.partition("-")
        row = out.setdefault((int(cid, 16), kind), [0, 99, 0, 0])
        row[0] += int(cnt)
        row[1] = min(row[1], int(lo))
        row[2] = max(row[2], int(hi or lo))
        row[3] += int(fd)
    return out


def expected(d):
    out = {}
    for k, (c, lo, hi, fd) in d["ids"].items():
        _ch, cid, kind = k.split("|")
        row = out.setdefault((int(cid, 16), kind), [0, 99, 0, 0])
        row[0] += c
        row[1] = min(row[1], lo)
        row[2] = max(row[2], hi)
        row[3] += fd
    return out


def test_generated_logs_match_python_can_reader(tmp_path):
    for kind, ext, fmt in (("blf", "blf", "blf"), ("asc", "asc", "can-asc"), ("trc", "trc", "can-trc"),
                           ("candump", "log", "candump")):
        t = run(tmp_path / kind, (FIX / f"acme.{ext}").read_bytes(), f"acme.{ext}")
        assert t.nodes[0].fmt == fmt, kind
        assert table(t) == expected(REF[kind]), kind
        info = t.nodes[0].meta["format_info"]
        prefix = {"can-asc": "asc", "can-trc": "trc"}.get(fmt, fmt)
        assert info[f"{prefix}_error_frames"] == REF[kind]["errors"], kind


def test_public_samples_match_python_can_reader(tmp_path):
    for name in ("issue_1905.blf", "logfile.asc", "test_CanMessage_V1_0_BUS1.trc", "test_CanMessage_V2_1.trc",
                 "test_CanFdMessage64.asc"):
        t = run(tmp_path / name, (FIX / name).read_bytes(), name)
        assert t.nodes[0].fmt.startswith(("blf", "can-")), name
        assert table(t) == expected(PUB[name]), name


def test_blf_header_facts_and_sizes(tmp_path):
    t = run(tmp_path, (FIX / "issue_1905.blf").read_bytes(), "x.blf")
    info = t.nodes[0].meta["format_info"]
    assert info["blf_file_size"] == "verified" and info["blf_containers"] == 3
    assert info["blf_start"] == "2024-12-31T14:09:40.222" and info["blf_stop"] == "2024-12-31T14:11:28.492"
    assert info["blf_object_types"] == {"101": 22, "115": 2} and info["blf_declared_objects"] == 22


def test_blf_truncated_and_damaged_containers(tmp_path):
    raw = (FIX / "acme.blf").read_bytes()
    t = run(tmp_path / "a", raw[:len(raw) - 20], "t.blf")
    assert t.nodes[0].fmt == "blf" and t.nodes[0].meta["warnings"]
    bad = bytearray(raw)
    bad[144 + 16 + 16 + 4:144 + 16 + 16 + 12] = b"\xff" * 8  # inside the first container's zlib stream
    t = run(tmp_path / "b", bytes(bad), "d.blf")
    assert t.nodes[0].fmt == "blf" and t.nodes[0].meta["format_info"]["blf_container_errors"] >= 1
    assert any("inflate" in w for w in t.nodes[0].meta["warnings"])


def test_blf_absurd_container_size_is_refused(tmp_path):
    head = struct.pack("<4sLBBBBBBBBQQLL8H8H", b"LOGG", 144, 1, 1, 0, 0, 1, 0, 0, 0, 144 + 48, 0, 0, 0, *([0] * 16))
    head += b"\0" * (144 - len(head))
    body = struct.pack("<H6xL4x", 2, 0xF0000000) + zlib.compress(b"\0" * 8)
    obj = struct.pack("<4sHHLL", b"LOBJ", 16, 1, 16 + len(body), 10) + body
    t = run(tmp_path, head + obj + b"\0" * 8, "bomb.blf")
    assert t.nodes[0].fmt == "blf" and any("skipped" in w for w in t.nodes[0].meta["warnings"])


def test_lookalikes_do_not_match(tmp_path):
    rnd = random.Random(7)
    blob = bytes(rnd.randrange(256) for _ in range(5000))
    for i, prefix in enumerate((b"LOGG", b"date ", b";$FILEVERSION=2.1\n", b"(1.0) can0 1#")):
        t = run(tmp_path / str(i), prefix + blob, "r.bin")
        assert t.nodes[0].fmt not in ("blf", "can-asc", "can-trc", "candump")
    t = run(tmp_path / "txt", b"date today\nnothing else\n", "n.asc")
    assert t.nodes[0].fmt not in ("can-asc",)
    t = run(tmp_path / "empty", b"date Sat Sep 30 15:06:13.191 2017\nbase hex  timestamps absolute\ninternal events logged\n", "e.asc")
    assert t.nodes[0].fmt == "can-asc" and t.nodes[0].meta["format_info"]["opened_empty"]
    t = run(tmp_path / "ver", b";just a comment\n; another\nint x;\n", "c.trc")
    assert t.nodes[0].fmt not in ("can-trc",)


def test_text_logs_tolerate_junk_lines(tmp_path):
    raw = (FIX / "acme.log").read_bytes() + b"garbage line\n(1.5) can0 zz#00\n"
    t = run(tmp_path, raw, "j.log")
    assert t.nodes[0].fmt == "candump" and t.nodes[0].meta["format_info"]["candump_other_lines"] == 2


def test_blf_absurd_object_size_is_not_allocated(tmp_path):
    head = struct.pack("<4sLBBBBBBBBQQLL8H8H", b"LOGG", 144, 1, 1, 0, 0, 1, 0, 0, 0, 144 + 48, 0, 0, 0, *([0] * 16))
    head += b"\0" * (144 - len(head))
    obj = struct.pack("<4sHHLL", b"LOBJ", 16, 1, 0xFFFFFFF0, 10) + b"\0" * 32
    t = run(tmp_path, head + obj, "huge.blf")
    assert t.nodes[0].fmt == "blf" and any("cut off" in w or "damaged" in w for w in t.nodes[0].meta["warnings"])
