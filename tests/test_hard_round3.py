"""Crashes found by `python -m bench.fuzzall` in round 3, each with the input that raised."""

from __future__ import annotations

from pathlib import Path

import pytest

from test_cod_support import root_warnings, scan_bytes

FOUND = Path(__file__).parent / "fixtures" / "hard" / "found"


def test_vendor_boot_with_a_cut_ramdisk_table_warns_instead_of_raising(tmp_path):
    data = (FOUND / "vendor-boot-cut-table.bin").read_bytes()
    tree = scan_bytes(tmp_path, "vendor_boot.img", data)
    assert tree.nodes[0].fmt == "vendor-boot"
    assert any("table cut short" in w for w in root_warnings(tree))
    assert not any("IndexError" in w or "struct.error" in w or "unpack_from" in w for w in root_warnings(tree))


def test_lzop_cut_inside_a_block_header_raises_a_typed_error(tmp_path):
    """bench.fuzzall (round 4, seed 1): a stream cut after the uncompressed length of a block raised struct.error."""
    data = (FOUND / "lzop-cut-block-header.bin").read_bytes()
    tree = scan_bytes(tmp_path, "x.lzo", data)
    assert not any("struct.error" in str(e) or "unpack requires" in str(e) for e in tree.stats.errors)
    assert not any("unpack requires" in w for w in root_warnings(tree))


def test_lzop_filtered_blocks_are_checked_after_unfiltering(tmp_path):
    """The block sums of a filtered stream cover the data after the filter is undone (real lzop 1.04, --filter=1);
    the merged reader checked them before and refused every filtered file."""
    import struct

    want = b"".join(struct.pack("<I", 0x08048000 + i * 16) + b"acme" for i in range(1500))
    tree = scan_bytes(tmp_path, "x.lzo", (FOUND / "lzop-filter1-adler.lzo").read_bytes())
    assert not tree.stats.errors
    from test_cod_support import shas, sha
    assert sha(want) in shas(tree)


def _ar(members):
    out = b"!<arch>\n"
    for name, body in members:
        out += (name.ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8) +
                str(len(body)).ljust(10)).encode() + b"`\n" + body + (b"\n" if len(body) & 1 else b"")
    return out


def test_ar_behind_a_pad_is_carved_and_a_lookalike_is_not(tmp_path):
    """unblob's 'padded' ar samples (differential, round 4): zeros before the archive; a bare '!<arch>' string with
    a header that is not a member header is still noise."""
    from test_cod_support import sha, shas

    body = b"acme member body\n"
    tree = scan_bytes(tmp_path, "padded.ar", bytes(16) + _ar([("a.txt/", body), ("b.txt/", b"x")]))
    assert sha(body) in shas(tree)
    junk = bytes(16) + b"!<arch>\n" + b"not a member header, just words " * 4 + b"`\n"
    tree = scan_bytes(tmp_path, "junk.bin", junk)
    assert not any(n.fmt == "ar" for n in tree.nodes)

@pytest.mark.parametrize("name", ["elfzip-cut-header.bin", "elfzip-short-phentsize.bin"])
def test_elf_appended_zip_probe_ignores_cut_headers_and_short_program_header_entries(name):
    """bench.fuzzall (round 4, seed 1): an ELF header cut before its program-header fields, and a program header
    entry size smaller than the entry layout, raised struct.error in the probe."""
    import io

    from firmbom.extract.handlers.cod_elfzip import ElfAppendedZip

    data = (FOUND / name).read_bytes()
    assert ElfAppendedZip().probe(io.BytesIO(data), 0, len(data)) is None