"""BLF LIN / Ethernet / FlexRay / CAN error objects (auto13_blfbus). The expected values are what the open ``vector_blf``
reader printed for the same file (fixtures/auto13/blf/bus3.dump; README says how it was made)."""

from __future__ import annotations

import struct
import zlib
from collections import Counter
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import auto13_blfbus as B

FIX = Path(__file__).parent / "fixtures" / "auto13" / "blf"


def scan(tmp_path: Path, data: bytes, name: str = "x.blf"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def table(t, name):
    node = next((n for n in t.nodes if n.path.endswith("/" + name)), None)
    return [ln.split("\t") for ln in t.blob_path(node).read_text().splitlines()[1:]] if node else []


def dump_rows():
    rows = []
    for ln in (FIX / "bus3.dump").read_text().splitlines():
        parts = ln.split()
        rows.append(dict(kv.split("=") for kv in parts[1:]) | {"t": int(parts[0])})
    return rows


def test_bus_tables_equal_vector_blf_reader(tmp_path):
    t = scan(tmp_path, (FIX / "bus3.blf").read_bytes())
    node = t.nodes[0]
    assert node.fmt == "blf" and not node.meta.get("warnings")
    info = node.meta["format_info"]
    assert info["blf_file_size"] == "verified" and info["blf_objects"] == info["blf_declared_objects"] == 147
    rows = dump_rows()
    # LIN frames and errors per (channel, id)
    frames, errs = Counter(), Counter()
    for r in rows:
        if r["t"] in (11, 57):
            frames[(r["ch"], int(r["id"]))] += 1
        elif r["t"] in (12, 60, 14, 61, 15, 58):
            errs[(r["ch"], int(r["id"]))] += 1
    got = {(c, int(i, 16)): (int(n), int(e)) for c, i, n, _d, _tx, e in table(t, "lin.txt")}
    assert got == {k: (frames[k], errs[k]) for k in set(frames) | set(errs)}
    # Ethernet conversations
    want = Counter()
    for r in rows:
        if r["t"] == 71:
            vlan = int(r["tci"]) & 0xFFF if int(r["tpid"]) in (0x8100, 0x88A8) else -1
            mac = lambda h: ":".join(h[i:i + 2] for i in range(0, 12, 2))  # noqa: E731
            want[(r["ch"], mac(r["src"]), mac(r["dst"]), int(r["type"]), vlan)] += 1
    got_eth = {(c, s, d, int(e, 16), int(v) if v else -1): int(n) for c, s, d, e, v, n, _b, _tx in table(t, "ethernet.txt")}
    for k, n in want.items():
        assert got_eth[k] == n
    # frame Ex / forwarded: addresses and VLAN id come out of the frame bytes (known from the generator)
    assert got_eth[("3", "07:08:09:0a:0b:0c", "01:02:03:04:05:06", 0x0806, -1)] == 3
    assert got_eth[("3", "07:08:09:0a:0b:0c", "01:02:03:04:05:06", 0x86DD, 7)] == 3
    # FlexRay slots
    want_fr = Counter((r["ch"], int(r["slot"])) for r in rows if r["t"] in (29, 30, 41, 50, 66))
    assert {(c, int(s)): int(n) for c, s, n, *_ in table(t, "flexray.txt")} == dict(want_fr)
    # events by bus, channel and kind
    kinds = {**B._LIN_ERR, **B._LIN_EVT_V1, **B._LIN_EVT_V2}
    bus_of = {**dict.fromkeys(kinds, "lin"), **dict.fromkeys(B._ETH_EVT, "ethernet"), **dict.fromkeys(B._FR_EVT, "flexray")}
    names = {**kinds, **B._ETH_EVT, **B._FR_EVT}
    want_ev = Counter((bus_of[r["t"]], r["ch"], names[r["t"]]) for r in rows if r["t"] in bus_of)
    got_ev = {(b, c, k): int(n) for b, c, k, n in table(t, "events.txt")}
    for k, n in want_ev.items():
        assert got_ev[k] == n, k
    assert got_ev[("can", "2", "overload_frame")] == 3 and got_ev[("can", "3", "fd_error_frame")] == 3
    assert info["blf_error_frames"] == 6  # CAN error (2) and CAN FD error 64 (104), three rounds each


def _blf(objs: bytes, declared_objects: int = 1) -> bytes:
    body = struct.pack("<H6xL4x", 2, len(objs)) + zlib.compress(objs)
    cont = struct.pack("<4sHHLL", b"LOBJ", 16, 1, 16 + len(body), 10) + body
    cont += b"\0" * (-len(cont) % 4)
    head = struct.pack("<4sLBBBBBBBBQQLL8H8H", b"LOGG", 144, 1, 1, 0, 0, 1, 0, 0, 0, 144 + len(cont), 0, declared_objects, 0,
                       *([0] * 16))
    return head + b"\0" * (144 - len(head)) + cont


def _obj(otype: int, payload: bytes) -> bytes:
    hdr = struct.pack("<LHHQ", 2, 0, 0, 1000)  # flags 2 = nanoseconds
    return struct.pack("<4sHHLL", b"LOBJ", 32, 1, 32 + len(payload), otype) + hdr + payload


def test_short_bus_objects_are_not_counted(tmp_path):
    objs = _obj(57, b"\0" * 20) + _obj(71, b"\0" * 4) + _obj(66, b"\0" * 6) + _obj(104, b"\1\0")
    t = scan(tmp_path, _blf(objs, 4))
    node = t.nodes[0]
    assert node.fmt == "blf"
    assert any("shorter than their layout" in w for w in node.meta["warnings"])
    info = node.meta["format_info"]
    assert "blf_lin_frames" not in info and "blf_ethernet_frames" not in info and info["blf_objects"] == 4


def test_absurd_ethernet_lengths_are_clamped(tmp_path):
    ex = struct.pack("<HHHHQLHHLL", 32, 0, 1, 1, 0, 0, 0, 0xFFFF, 0, 0) + b"\xaa" * 20
    t = scan(tmp_path, _blf(_obj(120, ex) + _obj(71, struct.pack("<6sH6sHHHHH", b"\1" * 6, 1, b"\2" * 6, 0, 0x800, 0, 0, 0xFFFF) + b"\0" * 8), 2))
    rows = table(t, "ethernet.txt")
    assert t.nodes[0].fmt == "blf" and len(rows) == 2


def test_many_distinct_lin_ids_stay_bounded(tmp_path):
    objs = b"".join(_obj(11, struct.pack("<HBB", 1, i & 0xFF, 2) + b"\0" * 20) for i in range(300))
    t = scan(tmp_path, _blf(objs, 300))
    assert t.nodes[0].meta["format_info"]["blf_lin_ids"] == 256
    assert t.nodes[0].meta["format_info"]["blf_lin_frames"] == 300
