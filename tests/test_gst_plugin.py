"""GStreamer plugins: the plugin descriptor names the source module and its release."""

from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

from firmbom.analyze.detectors.binary_meta import detect_gst_plugins
from firmbom.analyze.elf import elf_facts

BASE = 0x10000


def _plugin(name: bytes, fields: list[bytes], relocated: bool) -> bytes:
    """A 64-bit x86-64 plugin: one RW load segment holding the dynamic string table, the descriptor's strings,
    the descriptor and the dynamic section. ``relocated``: the descriptor's pointers are left zero in the file
    and given by RELATIVE relocations (as aarch64 BFD and lld link), else they sit in place."""
    body = bytearray(64 + 2 * 56)
    dynstr = b"\0gst_plugin_" + name + b"_get_desc\0gst_init\0"
    a_dynstr = BASE + len(body)
    body += dynstr
    addrs = []
    # the name is merged into the tail of a longer string, as the linker does
    for s in [b"gst" + name] + fields:
        addrs.append(BASE + len(body))
        body += s + b"\0"
    a_name = addrs[0] + 3
    body += bytes(-len(body) % 8)
    a_desc = BASE + len(body)
    # name, description, init, version, license, source, package, origin, release datetime
    ptrs = [a_name, addrs[1], 0, addrs[2], addrs[3], addrs[4], addrs[5], addrs[6], 0]
    body += struct.pack("<ii", 1, 22)
    for p in ptrs:
        body += struct.pack("<Q", 0 if relocated else p)
    rela = b""
    if relocated:
        for i, p in enumerate(ptrs):
            if p:
                rela += struct.pack("<QQq", a_desc + 8 + 8 * i, 8, p)
    a_rela = BASE + len(body)
    body += rela
    a_dyn = BASE + len(body)
    dyn = [(5, a_dynstr), (10, len(dynstr))]
    if rela:
        dyn += [(7, a_rela), (8, len(rela))]
    dyn += [(0, 0)]
    for tag, val in dyn:
        body += struct.pack("<QQ", tag, val)
    size = len(body)
    body[0:64] = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 2,
                                                                 64, 0, 0)
    body[64:120] = struct.pack("<IIQQQQQQ", 1, 6, 0, BASE, BASE, size, size, 0x1000)
    off_dyn = a_dyn - BASE
    body[120:176] = struct.pack("<IIQQQQQQ", 2, 6, off_dyn, a_dyn, a_dyn, size - off_dyn, size - off_dyn, 8)
    return bytes(body)


FIELDS = [b"Acme sinks", b"2.4.1", b"LGPL", b"acme-gst", b"Acme GStreamer", b"https://acme.example"]
WANT = {"name": "acmesink", "api": "1.22", "version": "2.4.1", "license": "LGPL", "source": "acme-gst",
        "package": "Acme GStreamer", "origin": "https://acme.example"}


def test_plugin_descriptor_is_read_through_its_pointers(tmp_path: Path):
    p = tmp_path / "libgstacmesink.so"
    p.write_bytes(_plugin(b"acmesink", FIELDS, relocated=False))
    assert elf_facts(p)["gst_plugin"] == WANT


def test_pointers_the_linker_left_to_relative_relocations_are_read_from_their_addends(tmp_path: Path):
    p = tmp_path / "libgstacmesink.so"
    p.write_bytes(_plugin(b"acmesink", FIELDS, relocated=True))
    assert elf_facts(p)["gst_plugin"] == WANT


def test_a_descriptor_without_a_release_is_not_read(tmp_path: Path):
    p = tmp_path / "libgstacmesink.so"
    p.write_bytes(_plugin(b"acmesink", [FIELDS[0], b"unknown"] + FIELDS[2:], relocated=False))
    assert "gst_plugin" not in elf_facts(p)


def _detect(*gps: dict):
    nodes = [SimpleNamespace(path=f"img/usr/lib/gstreamer-1.0/libgst{i}.so", fmt="elf") for i in range(len(gps))]
    view = SimpleNamespace(unique_leaf_files=lambda: {f"sha{i}": [n] for i, n in enumerate(nodes)})
    by = {id(n): g for n, g in zip(nodes, gps)}
    facts = SimpleNamespace(elf=lambda n: {"gst_plugin": by[id(n)]})
    return sorted((c.name, c.version, c.group_key, len(c.files)) for c in detect_gst_plugins(view, facts))


def test_plugins_belong_to_the_module_their_descriptor_names():
    a = dict(WANT)
    b = dict(WANT, name="acmesrc")
    core = dict(WANT, name="coreelements", source="gstreamer", version="1.26.3", package="GStreamer")
    assert _detect(a, b, core) == [("acme-gst", "2.4.1", "gst:acme-gst", 2),
                                   ("gstreamer", "1.26.3", "sig:gstreamer", 1)]
    assert _detect(dict(WANT, version=None)) == []
