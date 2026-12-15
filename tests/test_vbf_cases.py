"""VBF odd-but-plausible inputs: every case is invented data built here."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.vbf import crc16_ccitt

A = b"Acme boot loader 1.0 " * 40
B = b"Acme application 2.0 " * 40


def block(addr: int, data: bytes, bad: bool = False) -> bytes:
    return struct.pack(">II", addr, len(data)) + data + struct.pack(">H", crc16_ccitt(data) ^ (1 if bad else 0))


def header(dfi: str = "0x00", checksum: int | str | None = 0, extra: str = "", version: str = "2.6",
           keyword: str = "vbf_version") -> bytes:
    cs = "" if checksum is None else f' file_checksum = {checksum if isinstance(checksum, str) else hex(checksum)};\r\n'
    return (f'{keyword} = {version};\r\nheader {{\r\n sw_part_number = "ACME-1";\r\n sw_part_type = EXE;\r\n'
            f' ecu_address = 0x7E0;\r\n data_format_identifier = {dfi};\r\n{extra}{cs}}}').encode()


def vbf(blocks: list[bytes], **kw) -> bytes:
    body = b"".join(blocks)
    kw.setdefault("checksum", zlib.crc32(body))
    return header(**kw) + body


def run(tmp_path: Path, data: bytes, name: str = "acme.vbf"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def kids(tree) -> dict[str, object]:
    return {n.path.rsplit("/", 1)[-1]: n for n in tree.kids(0)}


def info(tree) -> dict:
    return tree.nodes[0].meta.get("format_info", {})


def blob(tree, node) -> bytes:
    return tree.blob_path(node).read_bytes()


def test_plain_file_is_verified(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A), block(0x40000, B)]))
    k = kids(t)
    assert t.nodes[0].fmt == "vbf"
    assert blob(t, k["block_00001000.bin"]) == A and blob(t, k["block_00040000.bin"]) == B
    i = info(t)
    assert i["vbf_block_crc"] == "verified" and i["vbf_file_checksum"] == "verified"
    assert i["vbf_data_format"] == "plain" and i["vbf_blocks"] == 2
    assert k["block_00001000.bin"].meta["vbf_block_crc"] == "verified"  # the verdict is on the member too


def test_bad_block_crc_is_reported_and_block_kept(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A, bad=True), block(0x40000, B)]))
    assert info(t)["vbf_block_crc"] == "mismatch (1 of 2 blocks)"
    assert "block_00001000.bin" in kids(t)
    assert any("fails its CRC-16" in w for w in t.nodes[0].meta["warnings"])


def test_file_checksum_mismatch_and_absent(tmp_path):
    t = run(tmp_path / "a", vbf([block(0x1000, A)], checksum=0x12345678))
    assert info(t)["vbf_file_checksum"].startswith("mismatch (header 0x12345678, computed 0x")
    t = run(tmp_path / "b", vbf([block(0x1000, A)], checksum=None))
    assert info(t)["vbf_file_checksum"] == "absent"


def test_file_checksum_covers_blocks_and_their_crc_not_the_header(tmp_path):
    body = block(0x1000, A) + block(0x4000, B)
    t = run(tmp_path, header(checksum=zlib.crc32(body)) + body)
    assert info(t)["vbf_file_checksum"] == "verified"
    t = run(tmp_path / "x", header(checksum=zlib.crc32(body[:-2])) + body)  # without the last trailer
    assert info(t)["vbf_file_checksum"].startswith("mismatch")


def test_compressed_blocks_are_named_and_not_emitted(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A), block(0x40000, B)], dfi="0x10"))
    k = kids(t)
    assert not any(n.endswith(".bin") for n in k)
    assert k["block_00001000.compressed"].kind == "other" and k["block_00040000.compressed"].kind == "other"
    assert info(t)["vbf_data_format"] == "compressed (method 1)"
    assert info(t)["vbf_block_crc"] == "verified"  # the CRC covers the stored bytes
    assert any("compressed (method 1)" in w and "no public description" in w for w in t.nodes[0].meta["warnings"])
    assert k["vbf_header.txt"].meta["vbf_sw_part_number"] == "ACME-1"  # identity survives


def test_encrypted_blocks_are_named_and_not_emitted(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A)], dfi="0x02"))
    k = kids(t)
    assert "block_00001000.encrypted" in k and "block_00001000.bin" not in k
    assert info(t)["vbf_data_format"] == "encrypted (method 2)"
    t = run(tmp_path / "both", vbf([block(0x1000, A)], dfi="0x11"))
    assert "block_00001000.encrypted" in kids(t) and info(t)["vbf_data_format"].startswith("encrypted (method 1)")


def test_unreadable_format_identifier_is_closed(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A)], dfi="0x1FF"))
    assert "block_00001000.bin" not in kids(t) and info(t)["vbf_data_format"].startswith("unreadable")


def test_zero_length_block_before_real_blocks(tmp_path):
    zero = struct.pack(">IIH", 0x800, 0, 0xFFFF)
    t = run(tmp_path, vbf([zero, block(0x2000, B)]))
    k = kids(t)
    assert t.nodes[0].fmt == "vbf" and blob(t, k["block_00002000.bin"]) == B
    assert info(t)["vbf_blocks"] == 1 and info(t)["vbf_file_checksum"] == "verified"


def test_zero_bytes_after_the_blocks_are_not_blocks(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A)]) + bytes(40))
    assert t.nodes[0].fmt == "vbf" and "block_00001000.bin" in kids(t)
    assert "vbf_incomplete_block" not in info(t)


def test_uppercase_keyword(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A)], keyword="VBF_VERSION").replace(b"header", b"HEADER", 1))
    assert t.nodes[0].fmt == "vbf" and blob(t, kids(t)["block_00001000.bin"]) == A
    assert info(t)["vbf_sw_part_number"] == "ACME-1"


def test_mixed_case_keyword_and_letter_prefixed_version(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A)], keyword="Vbf_Version", version="ACME3.0"))
    assert t.nodes[0].fmt == "vbf" and info(t)["vbf_version"] == "ACME3.0"


def test_header_only_is_a_named_vbf(tmp_path):
    t = run(tmp_path, header(checksum=None, extra=' call = 0x410;\r\n'))
    k = kids(t)
    assert t.nodes[0].fmt == "vbf"
    assert k["no_data_blocks"].kind == "other"
    assert k["vbf_header.txt"].meta["vbf_sw_part_number"] == "ACME-1" and k["vbf_header.txt"].meta["vbf_call"] == "0x410"
    assert any("without data blocks" in w for w in t.nodes[0].meta["warnings"])


def test_truncated_last_block_keeps_whole_blocks(tmp_path):
    data = vbf([block(0x1000, A), block(0x40000, B)])
    t = run(tmp_path, data[:-300])
    k = kids(t)
    assert blob(t, k["block_00001000.bin"]) == A and "block_00040000.bin" not in k
    i = info(t)
    assert i["vbf_incomplete_block"].startswith("0x40000: declares 840 bytes, ")
    assert i["vbf_file_checksum"] == "not checked (incomplete last block)"
    assert any("truncated file or trailing data" in w for w in t.nodes[0].meta["warnings"])


def test_leading_comment_bom_and_blank_lines_at_offset_zero(tmp_path):
    base = vbf([block(0x1000, A)])
    for n, lead in enumerate((b"// Acme flash file\r\n", b"\xef\xbb\xbf", b"\r\n", b"\n\n  \t", b"/* acme { */\r\n")):
        t = run(tmp_path / str(n), lead + base)
        assert t.nodes[0].fmt == "vbf", lead
        assert blob(t, kids(t)["block_00001000.bin"]) == A, lead


def test_vbf_inside_an_unknown_wrapper_is_still_carved(tmp_path):
    t = run(tmp_path, b"\x01\x02ACMEWRAP" + bytes(54) + vbf([block(0x1000, A)]))
    assert any(n.fmt == "vbf" for n in t.nodes)


def test_random_and_plain_text_are_not_vbf(tmp_path):
    t = run(tmp_path / "a", b"V" + bytes(range(256)) * 20, "v.bin")
    assert t.nodes[0].fmt != "vbf"
    t = run(tmp_path / "b", b"\n// a note about vbf_version = 2.6;\nheader { nothing }\n", "n.txt")
    assert t.nodes[0].fmt != "vbf"
    t = run(tmp_path / "c", b"vbf_version = 2.6;\nheader {\n a = 1;\n\x00\x01", "c.vbf")
    assert t.nodes[0].fmt != "vbf"


def test_absurd_block_length_is_an_incomplete_block_not_a_crash(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A)]) + struct.pack(">II", 0x2000, 0xFFFFFFF0) + b"xyz" * 20)
    assert "block_00001000.bin" in kids(t) and "declares 4294967280" in info(t)["vbf_incomplete_block"]


def test_adjacent_blocks_are_joined_into_one_image(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A), block(0x1000 + len(A), B)]))
    k = kids(t)
    name = f"image_00001000-{0x1000 + len(A) + len(B):08x}.bin"
    assert name in k and not any(n.startswith("block_") for n in k)
    assert blob(t, k[name]) == A + B
    assert k[name].meta["load_address"] == "0x1000" and k[name].meta["vbf_block_crc"] == "verified"
    assert k[name].meta["vbf_segments"] == f"0x1000+{len(A)},{0x1000 + len(A):#x}+{len(B)}"


def test_small_gap_is_filled_with_erased_bytes_and_a_large_gap_splits(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A), block(0x1000 + len(A) + 16, B), block(0x200000, A)]))
    k = kids(t)
    joined = next(n for n in k if n.startswith("image_00001000-"))
    assert blob(t, k[joined]) == A + b"\xff" * 16 + B
    assert blob(t, k["block_00200000.bin"]) == A


def test_string_across_a_block_boundary_is_in_the_image(tmp_path):
    payload = b"Acme RTOS version 7.1.3 build" + b"\x00" * 3
    cut = 12
    t = run(tmp_path, vbf([block(0x8000, payload[:cut]), block(0x8000 + cut, payload[cut:])]))
    (n,) = [n for n in t.kids(0)]
    assert blob(t, n) == payload


def test_overlapping_blocks_are_reported_later_wins(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, b"A" * 32), block(0x1010, b"B" * 32)]))
    (n,) = list(t.kids(0))
    assert blob(t, n) == b"A" * 16 + b"B" * 32
    assert any("overlapping flash range" in w for w in t.nodes[0].meta["warnings"])
    assert info(t)["flash_overlaps"] == 1


def test_joined_image_reports_a_bad_block_crc(tmp_path):
    t = run(tmp_path, vbf([block(0x1000, A, bad=True), block(0x1000 + len(A), B)]))
    (n,) = list(t.kids(0))
    assert n.meta["vbf_block_crc"] == "mismatch (1 of 2 blocks)"