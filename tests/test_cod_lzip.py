"""lzip (.lz): files made by lzip 1.23 and plzip, checked against the payload they were made from."""

from __future__ import annotations

import os
import struct

from test_cod_support import FIX, payload, root_warnings, scan_bytes, sha, shas

P = sha(payload())


def test_reference_files(tmp_path):
    for name in ("p.lz", "p_multi.lz", "p_plz.lz"):
        tree = scan_bytes(tmp_path, name, (FIX / name).read_bytes())
        assert tree.nodes[0].fmt == "lzip", name
        assert P in shas(tree), name


def test_trailing_bytes_are_reported_not_decoded(tmp_path):
    d = (FIX / "p.lz").read_bytes() + b"trailing junk"
    tree = scan_bytes(tmp_path, "t.lz", d)
    assert P in shas(tree)


def test_corrupt_trailer_gives_nothing(tmp_path):
    d = bytearray((FIX / "p.lz").read_bytes())
    d[-20] ^= 1  # the CRC-32 in the trailer
    tree = scan_bytes(tmp_path, "c.lz", bytes(d))
    assert P not in shas(tree)


def test_truncated_never_crashes(tmp_path):
    d = (FIX / "p.lz").read_bytes()
    for cut in (7, 40, len(d) // 2, len(d) - 50, len(d) - 21, len(d) - 1):
        sub = tmp_path / f"c{cut}"
        sub.mkdir()
        tree = scan_bytes(sub, "t.lz", d[:cut])
        if cut < len(d) - 40:  # the end marker was not reached: no complete payload
            assert P not in shas(tree)
        else:  # data complete, end marker or trailer cut: the unverified output carries a warning
            assert any("damaged" in w for w in root_warnings(tree)), cut


def test_absurd_dictionary_byte_and_noise_do_not_match(tmp_path):
    d = bytearray((FIX / "p.lz").read_bytes())
    d[5] = 0x0B  # 2^11: below the format's minimum
    assert scan_bytes(tmp_path, "d.lz", bytes(d)).nodes[0].fmt != "lzip"
    noise = b"LZIP\x01\x0c" + os.urandom(4000)
    sub = tmp_path / "n"
    sub.mkdir()
    assert scan_bytes(sub, "n.lz", noise).nodes[0].fmt != "lzip"


def test_member_size_field_is_checked(tmp_path):
    d = bytearray((FIX / "p.lz").read_bytes())
    d[-8:] = struct.pack("<Q", len(d) + 5)
    assert P not in shas(scan_bytes(tmp_path, "m.lz", bytes(d)))
