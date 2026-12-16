"""Zip oddities: stubs in front (offsets from the archive start or from the file start), an ELF stub, a missing or
damaged central directory (members from the local headers), data descriptors."""

from __future__ import annotations

import io
import struct
import zipfile

from test_cod_support import payload, root_warnings, scan_bytes, sha, shas

FILES = {"a.txt": payload("t"), "dir/b.bin": payload("b"), "dir/sub/c.bin": payload("c"), "empty": b""}
WANT = {sha(v) for v in FILES.values() if v}


def make_zip(prefix: bytes = b"", method: int = zipfile.ZIP_DEFLATED, stream: bool = False) -> bytes:
    """A zip written after ``prefix`` in the same buffer, so directory offsets count from the start of the buffer."""
    buf = io.BytesIO()
    buf.write(prefix)
    if stream:  # a writer that cannot seek back: sizes and CRC go into data descriptors

        class Unseekable(io.RawIOBase):
            def writable(self):
                return True

            def write(self, b):
                buf.write(b)
                return len(b)

        zf = zipfile.ZipFile(Unseekable(), "w", method)
    else:
        zf = zipfile.ZipFile(buf, "w", method)
    for k, v in FILES.items():
        zf.writestr(k, v)
    zf.close()
    return buf.getvalue()


def test_reference_zip_methods(tmp_path):
    for i, method in enumerate((zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)):
        sub = tmp_path / str(i)
        sub.mkdir()
        assert WANT <= shas(scan_bytes(sub, "m.zip", make_zip(method=method)))


def test_stub_in_front_offsets_from_file_start(tmp_path):
    z = make_zip(prefix=b"STUBSTUBSTUB" * 5)
    tree = scan_bytes(tmp_path, "s.bin", z)
    assert WANT <= shas(tree)


def test_stub_in_front_offsets_from_archive_start(tmp_path):
    inner = make_zip()
    tree = scan_bytes(tmp_path, "s.bin", b"\x7fXXXX stub bytes " * 8 + inner)
    assert WANT <= shas(tree)


def elf_stub() -> bytes:
    """A 64-bit little-endian ELF header with one program header covering the header and itself."""
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    return ehdr + phdr + b"\x00" * 200


def test_zip_appended_to_an_elf(tmp_path):
    stub = elf_stub()
    tree = scan_bytes(tmp_path, "run.bin", stub + make_zip())
    assert tree.nodes[0].fmt == "elf"
    assert WANT <= shas(tree)
    tree2 = scan_bytes(tmp_path / "..", "run2.bin", stub)
    assert not (WANT & shas(tree2))


def test_central_directory_missing_members_from_local_headers(tmp_path):
    z = make_zip()
    cut = z[: z.rfind(b"PK\x01\x02")]
    tree = scan_bytes(tmp_path, "nocd.zip", cut)
    assert WANT <= shas(tree)
    assert any("local file headers" in w for w in root_warnings(tree))


def test_data_descriptors_without_directory(tmp_path):
    z = make_zip(stream=True)
    cut = z[: z.rfind(b"PK\x01\x02")]
    tree = scan_bytes(tmp_path, "dd.zip", cut)
    assert WANT <= shas(tree)


def test_cut_in_the_middle_keeps_the_complete_members_and_a_marked_prefix(tmp_path):
    z = make_zip()
    cut = z[: len(z) * 6 // 10]
    tree = scan_bytes(tmp_path, "cut.zip", cut)
    got = shas(tree)
    assert sha(FILES["a.txt"]) in got
    assert sha(FILES["dir/sub/c.bin"]) not in got
    assert any("cut short" in w for w in root_warnings(tree))
    assert any(n.path.endswith(".partial") for n in tree.nodes)


def test_member_with_wrong_crc_is_not_emitted(tmp_path):
    z = bytearray(make_zip(method=zipfile.ZIP_STORED))
    cut = bytes(z[: z.rfind(b"PK\x01\x02")])
    i = cut.find(b"alpha")
    broken = bytearray(cut)
    broken[i] ^= 0x20
    tree = scan_bytes(tmp_path, "bad.zip", bytes(broken))
    assert sha(FILES["a.txt"]) not in shas(tree)
    assert sha(FILES["dir/sub/c.bin"]) in shas(tree)


def test_garbage_that_is_not_a_zip_stays_unknown(tmp_path):
    tree = scan_bytes(tmp_path, "g.zip", b"PK\x03\x04" + bytes(range(256)) * 4)
    assert not (WANT & shas(tree))


def test_zstd_method_member(tmp_path):
    """Method 93 (no Python writer exists): a zip assembled by hand around a frame made by the zstd reference library."""
    import zlib

    import zstandard

    data = payload()
    comp = zstandard.ZstdCompressor(level=9).compress(data)
    name = b"z.bin"
    crc = zlib.crc32(data)
    local = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 63, 0, 93, 0, 0x21, crc, len(comp), len(data), len(name), 0) + name + comp
    cd = struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 63, 63, 0, 93, 0, 0x21, crc, len(comp), len(data), len(name), 0, 0, 0, 0, 0, 0) + name
    eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(cd), len(local), 0)
    tree = scan_bytes(tmp_path, "z.zip", local + cd + eocd)
    assert sha(data) in shas(tree)


def test_version_needed_with_a_host_byte_is_still_a_zip(tmp_path):
    """Info-ZIP on Unix writes 0x314 (host 3, version 20) in the local header; the probe must look at the low byte."""
    raw = bytearray(make_zip())
    assert raw[4:6] == b"\x14\x00"
    raw[4:6] = struct.pack("<H", 0x314)  # the first local header only; the directory keeps 20
    assert WANT <= shas(scan_bytes(tmp_path, "v.zip", bytes(raw)))