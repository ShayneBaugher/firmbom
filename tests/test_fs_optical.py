"""Nero NRG and Alcohol MDS images are named with their facts, never expanded. The NRG files are built in the test
from the format notes (no Nero-written sample exists here): NOT verified against a real image."""

from __future__ import annotations

import random
import struct

from firmbom.extract.handlers import fs_optical as O
from test_fs_sparse import SparseImage, direct


def nrg5(tracks=2, mode=0, trailer=b"END!\0\0\0\0", sectors=40):
    data = bytes(2048 * sectors)
    ents = b"".join(struct.pack(">QQIIII", 2048 * i, 2048, mode, 0, i, 0) for i in range(tracks))
    chunks = b"ETN2" + struct.pack(">I", len(ents)) + ents + trailer
    off = len(data)
    return data + chunks + b"NER5" + struct.pack(">Q", off)


def nero(mode=0):
    data = bytes(2048 * 20)
    ent = struct.pack(">IIIIII", 0, 40960, mode, 0, 0, 0)[:20]
    chunks = b"ETNF" + struct.pack(">I", 20) + ent + b"END!\0\0\0\0"
    return data + chunks + b"NERO" + struct.pack(">I", len(data))


def image(raw):
    s = SparseImage(len(raw))
    s.patch(0, raw)
    return s


def run(tmp_path, monkeypatch, handler, raw):
    return direct(tmp_path, handler, image(raw), monkeypatch, O)


def test_nrg5_and_old_nero_are_named_with_track_facts(tmp_path, monkeypatch):
    ctx, got = run(tmp_path / "a", monkeypatch, O.Nrg(), nrg5(tracks=3, mode=0))
    assert got == {"nrg-image": ("other", "")} and ctx.meta["nrg"]["tracks"] == 3
    assert ctx.meta["nrg"]["first_mode"] == "mode1/2048" and any("not expanded" in w for w in ctx.warnings)
    ctx, got = run(tmp_path / "b", monkeypatch, O.Nrg(), nero(mode=3))
    assert ctx.meta["nrg"]["version"] == 1 and ctx.meta["nrg"]["first_mode"] == "mode1/2352 raw"


def test_nrg_hostile_inputs_do_not_match():
    h = O.Nrg()
    good = nrg5()
    assert h.probe(image(good), 0, len(good)) is not None
    cases = [good[:-8] + struct.pack(">Q", len(good)),  # chunk offset beyond the end
             nrg5(trailer=b"ABCD\0\0\0\0"),  # no END! chunk
             good[:-8] + struct.pack(">Q", 3),  # chunk offset into the data: not a chunk list
             bytes(len(good))]
    for raw in cases:
        assert h.probe(image(raw), 0, len(raw)) is None
    rnd = random.Random(9)
    junk = bytes(rnd.getrandbits(8) for _ in range(9000)) + b"NER5" + struct.pack(">Q", 100)
    assert h.probe(image(junk), 0, len(junk)) is None


def test_mds_descriptor_is_named(tmp_path, monkeypatch):
    raw = b"MEDIA DESCRIPTOR" + struct.pack("<BBHH", 1, 3, 0x10, 1) + bytes(0x58)
    ctx, got = run(tmp_path, monkeypatch, O.Mds(), raw)
    assert got == {"mds-image": ("other", "")} and ctx.meta["mds"] == {"version": "1.3", "media": "DVD", "sessions": 1}
    bad = b"MEDIA DESCRIPTOR" + struct.pack("<BBHH", 2, 3, 0x10, 1) + bytes(0x58)
    assert O.Mds().probe(image(bad), 0, len(bad)) is None
    bad = b"MEDIA DESCRIPTOR" + struct.pack("<BBHH", 1, 3, 0x77, 1) + bytes(0x58)
    assert O.Mds().probe(image(bad), 0, len(bad)) is None