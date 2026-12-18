"""Round 12, lane u12/real: named leaves for terminfo, kmod indexes, ld.so.cache and OpenPGP key files."""

from __future__ import annotations

import io
import os
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import real12_named as n

FX = Path(__file__).parent / "fixtures" / "real12"
CASES = [
    ("terminfo-linux", n.terminfo_header, "terminfo-compiled"),
    ("terminfo-screen.xterm-256color", n.terminfo_header, "terminfo-compiled"),
    ("kmod-modules.builtin.bin", n.kmod_header, "kmod-index"),
    ("ld.so.cache", n.ldcache_header, "ld-so-cache"),
    ("keyring-trixie-stable.pgp", n.pgp_header, "openpgp-keyring"),
    ("esp32c3-app.bin", n.esp_app_header, "esp-app-image"),
    ("rp2040-head.bin", n.rp2040_header, "rp2040-image"),
    ("cirrus-misc.wmfw", n.wmfw_header, "cirrus-wmfw"),
    ("cirrus-spk-prot.bin", n.wmdr_header, "cirrus-wmdr"),
]
HEADERS = {c[0]: c[1] for c in CASES}


def _run(header, data: bytes):
    return header(io.BytesIO(data), len(data))


@pytest.mark.parametrize("name,header,fmt", CASES)
def test_real_files_are_named(name, header, fmt):
    data = (FX / name).read_bytes()
    info = _run(header, data)
    assert info


def test_facts():
    assert _run(n.terminfo_header, (FX / "terminfo-linux").read_bytes())["term"] == "linux"
    assert _run(n.terminfo_header, (FX / "terminfo-screen.xterm-256color").read_bytes())["extended"] is True
    assert _run(n.kmod_header, (FX / "kmod-modules.builtin.bin").read_bytes()) == {"nodes": 489, "values": 347}
    assert _run(n.ldcache_header, (FX / "ld.so.cache").read_bytes())["entries"] == 853
    k = _run(n.pgp_header, (FX / "keyring-trixie-stable.pgp").read_bytes())
    assert k["first_packet"] == "public key" and k["packets"] == 5 and k["user_id"] == 1


@pytest.mark.parametrize("name,header,fmt", CASES)
def test_truncation_and_noise_do_not_match(name, header, fmt):
    data = (FX / name).read_bytes()
    prefix_only = name.startswith(("rp2040", "esp32"))  # judged by a leading part: a tail (flash padding) does not change the answer
    assert _run(header, data[:-3]) is None or name.startswith("terminfo") or prefix_only  # a cut terminfo may end on a table
    assert _run(header, data[: len(data) // 2]) is None
    assert _run(header, os.urandom(4096)) is None
    assert _run(header, bytes(4096)) is None
    assert _run(header, b"") is None
    assert prefix_only or _run(header, data + b"\x01\x02\x03\x04\x05\x06\x07\x08\x09") is None


@pytest.mark.parametrize("name,header,fmt", CASES)
def test_bit_flips_never_raise(name, header, fmt):
    data = bytearray((FX / name).read_bytes())
    for i in list(range(0, min(len(data), 96))) + list(range(0, len(data), max(1, len(data) // 61))):
        d = bytearray(data)
        d[i] ^= 0xFF
        _run(header, bytes(d))


def test_cirrus_facts_and_cross_checks():
    w = _run(n.wmfw_header, (FX / "cirrus-misc.wmfw").read_bytes())
    assert w["core"] == 4 and w["version"] == 3 and w["regions"] > 3 and "0xff" in w["region_types"]
    c = _run(n.wmdr_header, (FX / "cirrus-spk-prot.bin").read_bytes())
    assert c["items"] > 2 and "0xfe" in c["item_types"]
    assert _run(n.wmdr_header, (FX / "cirrus-misc.wmfw").read_bytes()) is None
    assert _run(n.wmfw_header, (FX / "cirrus-spk-prot.bin").read_bytes()) is None


def test_kmod_trie_loop_and_wild_offsets_are_refused():
    d = bytearray((FX / "kmod-modules.builtin.bin").read_bytes())
    struct.pack_into(">I", d, 8, 0x20000004)  # the root pointing into the header
    assert _run(n.kmod_header, bytes(d)) is None
    struct.pack_into(">I", d, 8, 0x0FFFFFF0)
    assert _run(n.kmod_header, bytes(d)) is None


def test_ldcache_string_offset_outside_table_is_refused():
    d = bytearray((FX / "ld.so.cache").read_bytes())
    struct.pack_into("<I", d, 48 + 4, 7)  # first entry's key offset points into the entry table
    assert _run(n.ldcache_header, bytes(d)) is None


def test_pgp_partial_length_and_unknown_tag_are_refused():
    d = bytearray((FX / "keyring-trixie-stable.pgp").read_bytes())
    d[0], d[1] = 0xC6, 0xE5  # new format, tag 6, partial body length
    assert _run(n.pgp_header, bytes(d)) is None
    d = bytearray((FX / "keyring-trixie-stable.pgp").read_bytes())
    d[0] = 0x80 | (1 << 2)  # old format tag 1 (public-key encrypted session key) is not a key file
    assert _run(n.pgp_header, bytes(d)) is None


@pytest.mark.parametrize("name,header,fmt", CASES)
def test_engine_names_the_leaf_and_keeps_it_data(tmp_path, name, header, fmt):
    p = tmp_path / "leaf.bin"
    p.write_bytes((FX / name).read_bytes())
    t = Extractor(tmp_path / "w", isolate=False).scan(p)
    root = t.nodes[0]
    assert root.fmt in (None, "data") and root.meta["named_leaf"]["format"] == fmt and not root.extracted






