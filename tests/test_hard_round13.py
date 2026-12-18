"""Hostile-input limits for the round 12 readers (harden lane, round 13): BLF containers, FIBEX and CDD XML, the CAN
text logs, ``.sym``, old LHA methods, the JFFS2 tail scan and solid RAR5.

Same helpers and promises as ``test_hard_round4.py`` (no crash, bounded time and output, no path that leaves the tree).
Inputs are the committed fixtures with in-process mutation, or built here; nothing large is committed."""

from __future__ import annotations

import random
import struct
import zlib
from pathlib import Path

import pytest
import test_hard_round4 as R4

from firmbom.extract.handlers import fs_b
from firmbom.extract.xmlsafe import MAX_DEPTH, parse_bounded
from firmbom.extract.base import NotThisFormat

FIXT = Path(__file__).parent / "fixtures"
A12 = FIXT / "auto12"


def _warnings(tree) -> str:
    return " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings") or [])


def _mutants(data: bytes, seed: int, count: int, flips: int = 4):
    rnd = random.Random(seed)
    for _ in range(count):
        d = bytearray(data)
        for _ in range(rnd.randint(1, flips)):
            d[rnd.randrange(len(d))] = rnd.randrange(256)
        yield bytes(d)


def _sweep(tmp_path, data: bytes, name: str, seed: int, count: int, limit: float = 30.0) -> None:
    for i, m in enumerate(_mutants(data, seed, count)):
        tree, secs = R4.run(tmp_path, m, name, leaf=f"m{i}")
        R4.check(tree, secs, f"{name} mutant {i}", limit)


# ---- BLF -----------------------------------------------------------------------------------------------------------


def _blf(containers: list[bytes]) -> bytes:
    """The fixture's file header (its declared size redone) followed by zlib log containers around ``containers``."""
    d = (A12 / "acme.blf").read_bytes()
    hdr = bytearray(d[:struct.unpack_from("<I", d, 4)[0]])
    body = b""
    for raw in containers:
        z = zlib.compress(raw, 9)
        obj = b"LOBJ" + struct.pack("<HHLL", 16, 1, 32 + len(z), 10) + struct.pack("<H6xL4x", 2, len(raw)) + z
        body += obj + b"\0" * (len(obj) % 4)
    struct.pack_into("<Q", hdr, 16, len(hdr) + len(body))
    return bytes(hdr) + body


def test_blf_object_claiming_four_gib_does_not_hold_later_containers(tmp_path):
    """An object whose size field says 4 GiB made the reader keep every later container (up to 16 GiB) in memory while it
    waited for the object's end, copying the whole buffer at each container. Objects over 16 MiB end the container."""
    first = b"LOBJ" + struct.pack("<HHLL", 16, 1, 0xFFFFFFF0, 1) + bytes(4 << 20)
    data = _blf([first] + [bytes(4 << 20)] * 5)
    tree, secs = R4.run(tmp_path, data, "a.blf")
    R4.check(tree, secs, "blf giant object", 20.0)
    assert "limit" in _warnings(tree)


def test_blf_container_claiming_more_than_the_limit_is_skipped(tmp_path):
    d = bytearray(_blf([bytes(1 << 16)]))
    hs = struct.unpack_from("<I", d, 4)[0]
    struct.pack_into("<L", d, hs + 16 + 8, 0x7FFFFFFF)  # the container's declared inflated size
    tree, secs = R4.run(tmp_path, bytes(d), "a.blf")
    R4.check(tree, secs, "blf container claim", 20.0)


def test_blf_thousands_of_empty_containers_walk_in_time(tmp_path):
    tree, secs = R4.run(tmp_path, _blf([b""] * 3000), "a.blf")
    R4.check(tree, secs, "blf empty containers", 30.0)


def test_blf_mutants_never_crash(tmp_path):
    _sweep(tmp_path, (A12 / "acme.blf").read_bytes(), "a.blf", 13, 25)
    _sweep(tmp_path, (A12 / "issue_1905.blf").read_bytes(), "b.blf", 14, 25)


# ---- text logs and .sym --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["acme.asc", "acme.trc", "acme.log", "test_CanMessage_V2_1.trc", "test_CanFdMessage64.asc"])
def test_can_text_log_mutants_never_crash(tmp_path, name):
    _sweep(tmp_path, (A12 / name).read_bytes(), name, 15, 12)


def test_can_text_log_with_endless_lines_is_bounded(tmp_path):
    head = (A12 / "acme.asc").read_bytes().split(b"\n")[:4]
    data = b"\n".join(head) + b"\n" + b"1.0 1 123 Rx d 8 " + b"00 " * 2_000_000 + b"\n"
    tree, secs = R4.run(tmp_path, data, "a.asc")
    R4.check(tree, secs, "asc endless line", 20.0)


def test_sym_mutants_never_crash(tmp_path):
    _sweep(tmp_path, (A12 / "sym" / "jopp-6.0.sym").read_bytes(), "a.sym", 16, 20)
    _sweep(tmp_path, (A12 / "sym" / "multiplexed_variables.sym").read_bytes(), "b.sym", 17, 20)


# ---- FIBEX and CDD ---------------------------------------------------------------------------------------------------


def _fibex(body: bytes) -> bytes:
    return (b'<?xml version="1.0"?><fx:FIBEX xmlns:fx="http://www.asam.net/xml/fbx" VERSION="3.1.0"><fx:ELEMENTS>'
            + body + b"</fx:ELEMENTS></fx:FIBEX>")


def test_fibex_multiplexer_graph_is_walked_in_time(tmp_path):
    """3,000 PDUs that reference the next three, 3,000 frames that start at the first: every frame walked the whole
    graph (up to 4,096 PDUs of the subtree scans each), 90 s for a 900 KB file. Results are remembered per PDU and the
    walk has a visit budget and keeps only the 64 names a frame lists."""
    n = 3000
    pdus = b"".join(
        b'<fx:PDU ID="p%d"><fx:SHORT-NAME>p</fx:SHORT-NAME>%s</fx:PDU>'
        % (i, b"".join(b'<fx:PDU-REF ID-REF="p%d"/>' % ((i + k) % n) for k in range(1, 4))) for i in range(n))
    frames = b"".join(
        b'<fx:FRAME ID="f%d"><fx:SHORT-NAME>f</fx:SHORT-NAME><fx:PDU-INSTANCES><fx:PDU-INSTANCE><fx:PDU-REF ID-REF="p%d"/>'
        b"</fx:PDU-INSTANCE></fx:PDU-INSTANCES></fx:FRAME>" % (i, i) for i in range(n))
    tree, secs = R4.run(tmp_path, _fibex(b"<fx:PDUS>" + pdus + b"</fx:PDUS><fx:FRAMES>" + frames + b"</fx:FRAMES>"), "a.xml")
    R4.check(tree, secs, "fibex mux graph", 25.0)


def test_xml_nested_deeper_than_the_limit_is_typed(tmp_path):
    depth = 20000
    tree, secs = R4.run(tmp_path, _fibex(b"<fx:FRAME>" * depth + b"</fx:FRAME>" * depth), "a.xml")
    R4.check(tree, secs, "fibex deep", 15.0)
    c = b'<?xml version="1.0"?><CANDELA>' + b"<X>" * depth + b"</X>" * depth + b"</CANDELA>"
    tree, secs = R4.run(tmp_path, c, "a.cdd", leaf="c")
    R4.check(tree, secs, "cdd deep", 15.0)


def test_parse_bounded_limits():
    with pytest.raises(NotThisFormat):
        parse_bounded(b"<a>" * (MAX_DEPTH + 1) + b"</a>" * (MAX_DEPTH + 1))
    with pytest.raises(NotThisFormat):
        parse_bounded(b"<a>" + b"<b/>" * 20 + b"</a>", max_elements=10)
    with pytest.raises(NotThisFormat):
        parse_bounded(b"<a><b></a>")
    with pytest.raises(NotThisFormat):
        parse_bounded(b"")
    assert parse_bounded(b"<a>" * MAX_DEPTH + b"</a>" * MAX_DEPTH).tag == "a"


def test_xml_entity_bomb_behind_a_long_comment_is_typed(tmp_path):
    """The DOCTYPE check reads the first 64 KiB; a comment pushes the DOCTYPE past it and the C parser's amplification
    guard has to stop the expansion."""
    ents = b"".join(b'<!ENTITY e%d "%s">' % (i + 1, b"&e%d;" % i * 10) for i in range(1, 9))
    bomb = b'<!DOCTYPE x [<!ENTITY e1 "' + b"x" * 100 + b'">' + ents + b"]>"
    pad = b"<!--" + b"-" * 70000 + b"-->"
    doc = (b'<?xml version="1.0"?>' + pad + bomb
           + b'<fx:FIBEX xmlns:fx="http://www.asam.net/xml/fbx" VERSION="3.1.0"><fx:ELEMENTS>&e9;</fx:ELEMENTS></fx:FIBEX>')
    tree, secs = R4.run(tmp_path, doc, "a.xml")
    R4.check(tree, secs, "fibex late doctype", 20.0)
    tree, secs = R4.run(tmp_path, b'<?xml version="1.0"?>' + pad + bomb + b"<CANDELA><ECUDOC>&e9;</ECUDOC></CANDELA>", "a.cdd", leaf="c")
    R4.check(tree, secs, "cdd late doctype", 20.0)


def test_fibex_and_cdd_mutants_never_crash(tmp_path):
    _sweep(tmp_path, (A12 / "fibex" / "test_frame_decoding.xml").read_bytes(), "a.xml", 18, 15)
    _sweep(tmp_path, (A12 / "fibex" / "dlt_nonverbose.xml").read_bytes(), "b.xml", 19, 15)
    _sweep(tmp_path, (A12 / "cdd" / "acme.cdd").read_bytes(), "a.cdd", 20, 15)


# ---- old LHA methods -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["lh1-text.lzh", "lz5-text.lzs", "lzs-text.lzs", "lhx-text.lzh", "osk-h2-lh1.lzh"])
def test_old_lha_mutants_never_crash(tmp_path, name):
    _sweep(tmp_path, (FIXT / "cod12" / "lzh" / name).read_bytes(), name, 21, 12)


def test_lh1_member_claiming_64_mib_from_a_short_stream_ends_quickly(tmp_path):
    """The member header's original size is raised to 64 MiB over a few KiB of stream (header CRC redone is not needed:
    the stored CRC-16 of the data fails, so nothing is kept)."""
    d = bytearray((FIXT / "cod12" / "lzh" / "lh1-text.lzh").read_bytes())
    assert d[2:7] == b"-lh1-"
    struct.pack_into("<L", d, 11, 64 << 20)
    tree, secs = R4.run(tmp_path, bytes(d), "a.lzh")
    R4.check(tree, secs, "lh1 oversize claim", 30.0)


# ---- JFFS2 tail scan -----------------------------------------------------------------------------------------------


def _jffs2() -> bytes:
    j = (FIXT / "fs_b" / "jffs2_le.img").read_bytes().rstrip(b"\xff")
    return j + b"\0" * ((-len(j)) % 4)


@pytest.mark.parametrize("pattern", [fs_b.JFFS2_LE, fs_b.JFFS2_BE, b"\x85\x19\x01\xe0", b"\x19\x85\xe0\x02"])
def test_jffs2_tail_of_magic_bytes_is_probed_in_time(tmp_path, pattern):
    """A JFFS2 volume, 2 MiB of erased space, then 8 MiB of nothing but magic bytes: every pair was a candidate that cost
    a seek, a read and a CRC (16 MiB took 37 s). The head scan stops at the first candidate past the gap and the
    candidate pattern now includes the node type."""
    blob = _jffs2() + b"\xff" * (2 << 20) + pattern * ((8 << 20) // len(pattern))
    img = tmp_path / "t.bin"
    img.write_bytes(blob)
    import time
    t0 = time.time()
    with open(img, "rb") as f:
        m = fs_b.Jffs2().probe(f, 0, len(blob))
    assert time.time() - t0 < 5.0
    assert m is not None and m.length is not None and m.length < 1 << 20


def test_jffs2_volume_then_magic_noise_ends_at_its_last_node(tmp_path):
    j = _jffs2()
    blob = j + b"\xff" * (3 << 20) + fs_b.JFFS2_LE * 4096
    img = tmp_path / "t.bin"
    img.write_bytes(blob)
    with open(img, "rb") as f:
        m = fs_b.Jffs2().probe(f, 0, len(blob))
    assert m is not None and m.length is not None and len(j) <= m.length < len(j) + 4096


def test_jffs2_candidates_still_find_a_node_that_follows_stray_magic():
    import io
    j = _jffs2()
    blob = b"\x85\x19" * 3 + j
    assert 6 in list(fs_b._j_candidates(io.BytesIO(blob), 0, len(blob)))


def test_jffs2_mutants_never_crash(tmp_path):
    _sweep(tmp_path, (FIXT / "fs_b" / "jffs2_le.img").read_bytes(), "a.jffs2", 22, 15)


# ---- solid RAR5 ----------------------------------------------------------------------------------------------------


def test_solid_rar_mutants_never_crash(tmp_path):
    _sweep(tmp_path, (FIXT / "int12" / "solid_empty_first.rar").read_bytes(), "a.rar", 23, 25)


def test_solid_rar_cut_everywhere_is_typed(tmp_path):
    d = (FIXT / "int12" / "solid_empty_first.rar").read_bytes()
    for i, cut in enumerate(range(8, len(d), max(1, len(d) // 20))):
        tree, secs = R4.run(tmp_path, d[:cut], "a.rar", leaf=f"c{i}")
        R4.check(tree, secs, f"rar cut {cut}", 20.0)
