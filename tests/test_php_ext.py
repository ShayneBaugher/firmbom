"""PHP extensions: the zend_module_entry names the module and its release."""

from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

from firmbom.analyze.detectors.binary_meta import detect_php_extensions
from firmbom.analyze.elf import elf_facts


def _ext(name: bytes, version: bytes, api: int = 20220829, cut: int = 5) -> bytes:
    """A 64-bit extension with no section headers (as sstrip leaves it); the module entry is the last thing in
    the file and the high bytes of its build-id pointer are cut off, as sstrip trims trailing zeros."""
    base = 0x10000
    strings = name + b"\0" + version + b"\0" + b"API%d,NTS\0" % api
    off_str = 64 + 56
    off_ent = off_str + len(strings)
    off_ent += (-off_ent) % 8
    a_name, a_ver, a_build = base + off_str, base + off_str + len(name) + 1, base + off_str + len(name) + len(version) + 2
    ent = bytearray(168)
    struct.pack_into("<HxxI", ent, 0, 168, api)
    struct.pack_into("<Q", ent, 32, a_name)
    struct.pack_into("<Q", ent, 88, a_ver)
    struct.pack_into("<Q", ent, 160, a_build)
    body = bytearray(off_ent) + ent
    body = body[:len(body) - cut]
    size = len(body)
    body[0:64] = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 1,
                                                                 64, 0, 0)
    body[64:120] = struct.pack("<IIQQQQQQ", 1, 6, 0, base, base, size, size + cut, 0x1000)
    body[off_str:off_str + len(strings)] = strings
    return bytes(body)


def test_module_entry_is_read_without_section_headers(tmp_path: Path):
    p = tmp_path / "acmecache.so"
    p.write_bytes(_ext(b"acmecache", b"5.3.7"))
    pm = elf_facts(p)["php_module"]
    assert pm == {"name": "acmecache", "api": 20220829, "build_id": "API20220829,NTS", "version": "5.3.7"}


def _detect(pm: dict):
    node = SimpleNamespace(path="img/usr/lib/php8/x.so", fmt="elf")
    view = SimpleNamespace(unique_leaf_files=lambda: {"sha": [node]})
    facts = SimpleNamespace(elf=lambda n: {"php_module": pm})
    return [(c.name, c.version) for c in detect_php_extensions(view, facts)]


def test_separately_released_extension_is_its_own_component():
    assert _detect({"name": "redis", "api": 20220829, "version": "5.3.7"}) == [("php-redis", "5.3.7")]
    assert _detect({"name": "acme_cache", "api": 20990101, "version": "1.0.0"}) == [("php-acme-cache", "1.0.0")]
    # an extension built with PHP carries PHP's own release: it stays with PHP
    assert _detect({"name": "ctype", "api": 20220829, "version": "8.2.29"}) == []
    assert _detect({"name": "acme", "api": 20220829, "version": None}) == []


def test_bundled_extensions_with_their_own_version_constant_stay_with_php():
    assert _detect({"name": "dom", "api": 20220829, "version": "20031129"}) == []
    assert _detect({"name": "zip", "api": 20220829, "version": "1.21.1"}) == []
    assert _detect({"name": "Zend OPcache", "api": 20220829, "version": "8.2.29"}) == []
    # moved out to PECL: a release of its own is a separate extension
    assert _detect({"name": "mcrypt", "api": 20220829, "version": "1.0.6"}) == [("php-mcrypt", "1.0.6")]