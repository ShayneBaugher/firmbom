"""Small codec cases: LZMA-alone with unusual properties, and the like."""

from __future__ import annotations

import hashlib

from test_cod_support import FIX, payload, scan_bytes, sha, shas

P = sha(payload())


def test_lzma_alone_with_unusual_properties(tmp_path):
    for name in ("p_lc0.lzma", "p_lc4.lzma"):
        sub = tmp_path / name
        sub.mkdir()
        tree = scan_bytes(sub, name, (FIX / name).read_bytes())
        assert tree.nodes[0].fmt == "lzma-props", name
        assert P in shas(tree), name


def test_unusual_properties_are_not_carved_from_noise(tmp_path):
    noise = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(200))
    blob = noise + b"\x12\x00\x00\x80\x00" + noise  # a plausible header inside a blob
    tree = scan_bytes(tmp_path, "blob.bin", blob)
    assert all(n.fmt != "lzma-props" for n in tree.nodes)
    tree = scan_bytes(tmp_path / "..", "noise.bin", b"\x12\x00\x00\x80\x00" + b"\x00" * 4 + noise)
    assert tree.nodes[0].fmt != "lzma-props"


def test_thin_ar_archive_is_named_with_its_member_paths(tmp_path):
    tree = scan_bytes(tmp_path, "thin.a", (FIX / "thin.a").read_bytes())
    assert tree.nodes[0].fmt == "ar-thin"
    names = {n.path.split("/", 1)[1] for n in tree.nodes[1:]}
    assert {"a.txt", "b.bin", "c.bin"} <= names
    assert not any(n.kind == "file" and n.size for n in tree.nodes[1:])


def test_thin_ar_damaged_header_is_not_thin(tmp_path):
    d = bytearray((FIX / "thin.a").read_bytes())
    d[8 + 58] = 0x20  # the header terminator
    assert scan_bytes(tmp_path, "bad.a", bytes(d)).nodes[0].fmt != "ar-thin"


def test_rar5_solid_archive_with_an_empty_member(tmp_path):
    from test_cod_support import root_warnings

    tree = scan_bytes(tmp_path, "s.rar", (FIX / "solid_empty.rar").read_bytes())
    assert {sha(payload(p)) for p in "tbc"} <= shas(tree)
    assert not root_warnings(tree)
    assert any(n.path.endswith("/empty") and n.size == 0 for n in tree.nodes)


def test_lrzip_lzo_backend_opens_and_zpaq_stays_named(tmp_path):
    from test_cod_support import root_warnings

    tree = scan_bytes(tmp_path, "l.lrz", (FIX / "p_lzo.lrz").read_bytes())
    assert P in shas(tree)
    sub = tmp_path / "z"
    sub.mkdir()
    tree = scan_bytes(sub, "z.lrz", (FIX / "p_zpaq.lrz").read_bytes())
    assert P not in shas(tree) and any("ZPAQ" in w for w in root_warnings(tree))


def test_compress_stream_that_expands_hugely_in_its_first_block_is_still_recognised(tmp_path):
    zeros = b"\0" * (6 << 20)
    tree = scan_bytes(tmp_path, "s.Z", (FIX / "p_sparse.Z").read_bytes())
    assert sha(zeros + payload() + zeros) in shas(tree)


def test_odc_cpio_with_a_legacy_code_page_name_opens(tmp_path):
    tree = scan_bytes(tmp_path, "cp866.cpio", (FIX / "lib" / "cpio_odc_cp866.cpio").read_bytes())
    assert tree.nodes[0].fmt == "cpio"
    assert "e9d4b33858641889fada0905ad3223f6190114b4449a9bd8ef128edc64fb97f2" in shas(tree)


def test_odc_magic_with_bad_digits_is_not_cpio(tmp_path):
    raw = bytearray((FIX / "lib" / "cpio_odc_cp866.cpio").read_bytes())
    raw[20] = 0xE9  # a non-octal byte in the header
    assert scan_bytes(tmp_path, "bad.cpio", bytes(raw)).nodes[0].fmt != "cpio"


def test_lha_with_an_unusable_later_header_keeps_the_earlier_members(tmp_path):
    want = {"60f47caf717b06cf21b3bbb7775e49269a1b5cd6b94bba62da29a2ecb048ccf2",
            "d0c504f06bbd64d183524eb35e5482ee5d966d456b905a24147165b2904d301b"}
    tree = scan_bytes(tmp_path, "o.lzh", (FIX / "lib" / "lha_oversize_header.lzh").read_bytes())
    assert tree.nodes[0].fmt == "lzh" and want <= shas(tree)
    sub = tmp_path / "u"
    sub.mkdir()
    tree = scan_bytes(sub, "u.lzh", (FIX / "lib" / "lha_trailing_junk_header.lzh").read_bytes())
    assert tree.nodes[0].fmt == "lzh"
    assert "d4a6e95ceab1fdc8a6b219e2f36f68916bc9c01fe9592be7582c4f8b6c392598" in shas(tree)


def test_lha_whose_first_header_is_unusable_is_not_lzh(tmp_path):
    raw = bytearray((FIX / "lib" / "lha_oversize_header.lzh").read_bytes())
    raw[0] = 0x00
    assert scan_bytes(tmp_path, "b.lzh", bytes(raw)).nodes[0].fmt != "lzh"


def test_lzop_files_back_to_back_are_one_stream(tmp_path):
    for name in ("p.lzo", "p_crc32.lzo", "p_parts.lzo"):
        sub = tmp_path / name
        sub.mkdir()
        assert P in shas(scan_bytes(sub, name, (FIX / name).read_bytes())), name


def test_lzop_block_checksum_mismatch_is_not_emitted_as_data(tmp_path):
    from test_cod_support import root_warnings

    raw = bytearray((FIX / "p.lzo").read_bytes())
    raw[len(raw) // 2] ^= 0x10  # inside a compressed block
    tree = scan_bytes(tmp_path, "bad.lzo", bytes(raw))
    assert P not in shas(tree)
