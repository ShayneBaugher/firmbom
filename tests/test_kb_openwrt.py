"""OpenWrt sources for the YARA generator: the feed index, .ipk packages and section-stripped ELF files (invented
packages: acmed, libacme)."""

from __future__ import annotations

import io
import struct
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import kb_openwrt_sources as ow  # noqa: E402
import kb_yara_rules as gen  # noqa: E402

INDEX = """Package: acmed
Version: 2023-05-23-75a3b870-1
Depends: libc, libacme20230523
Filename: acmed_2023-05-23-75a3b870-1_mipsel_24kc.ipk
SHA256sum: aa
Description:  Acme daemon
 continued description

Package: libacme20230523
Version: 2023-05-23-75a3b870-1
Filename: libacme20230523_2023-05-23-75a3b870-1_mipsel_24kc.ipk
SHA256sum: bb

Package: acmed-extra
Version: 1.0-1
Filename: acmed-extra_1.0-1_mipsel_24kc.ipk
"""


def test_parse_packages_reads_stanzas_and_continuation_lines():
    st = ow.parse_packages(INDEX)
    assert [s["Package"] for s in st] == ["acmed", "libacme20230523", "acmed-extra"]
    assert st[0]["Description"] == "Acme daemon\ncontinued description"


def test_select_groups_a_projects_packages_and_takes_its_own_version():
    got = ow.select(ow.parse_packages(INDEX), {"acmed": r"acmed|libacme\d*"}, "https://example.invalid/base")
    rel = got["acmed"]
    assert rel["upstream"] == "2023-05-23-75a3b870"
    assert [d["package"] for d in rel["debs"]] == ["acmed", "libacme20230523"]  # acmed-extra is not the project's
    assert all(d["role"] == "ipk" and d["url"].startswith("https://example.invalid/base/") for d in rel["debs"])


def test_upstream_drops_the_package_release():
    assert ow.upstream("2024.10.18~1aef9791-r1") == "2024.10.18~1aef9791"
    assert ow.upstream("1.2.3-2") == "1.2.3"


def _tar_gz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, body in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tf.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def _stripped_elf(rodata: bytes, dynstr: bytes) -> bytes:
    """A little-endian ELF32 file with no section headers: one PT_LOAD over the whole file, a PT_DYNAMIC whose
    DT_STRTAB points at ``dynstr``."""
    ehdr, phdr = 52, 32
    phoff = ehdr
    dyn_off = phoff + 2 * phdr
    dyn = struct.pack("<iIiIiI", 5, 0, 10, len(dynstr), 0, 0)  # DT_STRTAB (patched below), DT_STRSZ, DT_NULL
    str_off = dyn_off + len(dyn)
    ro_off = str_off + len(dynstr)
    total = ro_off + len(rodata)
    dyn = struct.pack("<iIiIiI", 5, str_off, 10, len(dynstr), 0, 0)  # vaddr == file offset (load at 0)
    head = b"\x7fELF" + bytes([1, 1, 1]) + bytes(9)
    head += struct.pack("<HHIIIIIHHHHHH", 2, 8, 1, 0, phoff, 0, 0, ehdr, phdr, 2, 40, 0, 0)
    ph = struct.pack("<IIIIIIII", 1, 0, 0, 0, total, total, 5, 0x1000)
    ph += struct.pack("<IIIIIIII", 2, dyn_off, dyn_off, dyn_off, len(dyn), len(dyn), 6, 4)
    return head + ph + dyn + dynstr + rodata


def test_stripped_elf_strings_skip_the_dynamic_string_table():
    elf = _stripped_elf(b"\0acmed: cannot open the acme socket\0", b"\0libacme.so.20230523\0acme_connect_now\0")
    strs = gen._object_strings(elf)
    assert "acmed: cannot open the acme socket" in strs
    assert not any("libacme.so" in s or "acme_connect_now" in s for s in strs)


def test_ipk_elf_files_reads_the_data_archive():
    elf = _stripped_elf(b"\0acmed: cannot open the acme socket\0", b"\0libc.so\0")
    data = _tar_gz({"./usr/sbin/acmed": elf, "./etc/config/acmed": b"config acmed\n"})
    ipk = _tar_gz({"./debian-binary": b"2.0\n", "./data.tar.gz": data, "./control.tar.gz": _tar_gz({})})
    got = list(gen._ipk_elf_files(ipk))
    assert [n for n, _b in got] == ["./usr/sbin/acmed"]
