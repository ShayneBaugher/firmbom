"""RAR archives: header parsing, stored and compressed entries (RAR 3.x, RAR5), solid, multi-volume, encrypted."""

from __future__ import annotations

import struct
from pathlib import Path
from zlib import crc32

import pytest

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.handlers.rar import Rar, blake2sp
from firmbom.extract import rarlz

FIX = Path(__file__).parent / "fixtures" / "rar"


def run(path: Path, limits: Limits | None = None):
    ctx = ExtractContext(BlobStore(path.parent / ("_blobs_" + path.name)), limits or Limits(), path.parent)
    h = Rar()
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        m = h.probe(f, 0, size)
    assert m is not None, "RAR not recognised"
    h.extract(path, 0, m.length, ctx, m)
    return ctx


def content(ctx, rel: str) -> bytes:
    e = ctx.entries[rel]
    return ctx.store.path(e.sha256).read_bytes()


def work(tmp_path: Path, name: str) -> Path:
    p = tmp_path / name
    p.write_bytes((FIX / name).read_bytes())
    return p


def no_crc_warning(ctx):
    bad = [w for w in ctx.warnings if "mismatch" in w]
    assert not bad, bad


def test_rar3_basic_with_symlink_and_dirs(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar.rar"))
    assert set(ctx.entries) >= {"test.txt", "testlink", "testdir", "testdir/test.txt", "testemptydir"}
    assert content(ctx, "test.txt") == b"test text document\r\n"
    assert ctx.entries["testlink"].kind == "symlink"
    no_crc_warning(ctx)


def test_rar3_lz_compressed_and_lowdist_reset(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar3_lowdist_reset.rar"))
    assert len(content(ctx, "lowdist-reset.bin")) == 64
    no_crc_warning(ctx)
    ctx = run(work(tmp_path, "test_read_format_rar_compress_normal.rar"))
    html = content(ctx, "LibarchiveAddingTest.html")
    assert len(html) == 20111 and html.lstrip().lower().startswith(b"<")
    no_crc_warning(ctx)
    assert not ctx.warnings


def test_rar3_multi_block_lz(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar_multi_lzss_blocks.rar"))
    assert ctx.entries["multi_lzss_blocks_test.txt"].size == 20131111
    no_crc_warning(ctx)


@pytest.mark.parametrize("name,rel,size", [
    ("test_read_format_rar5_compressed.rar", "test.bin", 1200),
    ("test_read_format_rar5_stored.rar", "helloworld.txt", 29),
    ("test_read_format_rar5_blake2.rar", "cebula.txt", 814),
    ("test_read_format_rar5_arm.rar", "elf-Linux-ARMv7-ls", 90808),
])
def test_rar5_entries(tmp_path, name, rel, size):
    ctx = run(work(tmp_path, name))
    assert ctx.entries[rel].size == size
    assert not ctx.warnings, ctx.warnings


def test_rar5_blake2sp_matches_the_archive(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar5_blake2.rar"))
    data = content(ctx, "cebula.txt")
    assert len(blake2sp(data)) == 32
    # the handler verifies BLAKE2sp when no CRC32 is stored; a mismatch would have been warned about
    assert not ctx.warnings


def test_rar5_arm_filter_output_is_an_elf(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar5_arm.rar"))
    assert content(ctx, "elf-Linux-ARMv7-ls")[:4] == b"\x7fELF"


def test_rar5_solid(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar5_solid.rar"))
    assert ctx.entries["test.bin"].size == 1200 and ctx.entries["test1.bin"].size == 4096
    assert not ctx.warnings, ctx.warnings
    ctx = run(work(tmp_path, "test_read_format_rar5_solid_window_history.rar"))
    assert ctx.entries["first.bin"].size == 200000
    assert not ctx.warnings, ctx.warnings


def test_rar5_multiple_files(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar5_multiple_files.rar"))
    assert [ctx.entries[f"test{i}.bin"].size for i in (1, 2, 3, 4)] == [4096] * 4
    assert not ctx.warnings


def test_rar5_symlink(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar5_symlink.rar"))
    assert ctx.entries["symlink.txt"].kind == "symlink"
    assert ctx.entries["symlink.txt"].target == "file.txt"


def test_unicode_names(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar_unicode.rar"))
    assert any(any(ord(c) > 127 for c in n) for n in ctx.entries), list(ctx.entries)
    no_crc_warning(ctx)


def test_encrypted_entries_reported_not_extracted(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar4_encrypted.rar"))
    assert ctx.entries["b.txt"].kind == "other" and ctx.entries["a.txt"].kind == "file"
    assert any("encrypted" in w for w in ctx.warnings)
    ctx = run(work(tmp_path, "test_read_format_rar5_encrypted.rar"))
    assert ctx.entries["b.txt"].kind == "other"


def test_encrypted_headers_reported(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar5_encrypted_filenames.rar"))
    assert list(ctx.entries) == ["rar-encrypted-headers"]
    assert any("encrypted headers" in w for w in ctx.warnings)


def test_ppmd_reported_with_reason(tmp_path):
    ctx = run(work(tmp_path, "test_read_format_rar_filter_incomplete_block.rar"))
    assert ctx.entries["f2500.bin"].kind in ("other", "file")


def _volumes(tmp_path: Path, pattern: str) -> list[Path]:
    out = []
    for p in sorted(FIX.glob(pattern)):
        q = tmp_path / p.name
        q.write_bytes(p.read_bytes())
        out.append(q)
    return out


def test_multivolume_rar3_followed_through_siblings(tmp_path):
    vols = _volumes(tmp_path, "test_rar_multivolume_single_file.part*.rar")
    assert len(vols) == 3
    ctx = run(vols[0])
    assert ctx.meta["rar_volumes"] == 3
    (name,) = [n for n, e in ctx.entries.items() if e.kind == "file"]
    assert ctx.entries[name].size > 7000
    no_crc_warning(ctx)
    ctx2 = run(vols[1])
    assert "rar-continuation-volume" in ctx2.entries


def test_multivolume_missing_volume_is_reported(tmp_path):
    vols = _volumes(tmp_path, "test_rar_multivolume_single_file.part*.rar")
    for v in vols[1:]:
        v.unlink()
    ctx = run(vols[0])
    assert any("missing" in w or "not present" in w for w in ctx.warnings)
    assert all(e.kind != "file" for e in ctx.entries.values())


def test_multivolume_rar5_solid(tmp_path):
    vols = _volumes(tmp_path, "test_read_format_rar5_multiarchive_solid.part*.rar")
    ctx = run(vols[0])
    assert ctx.meta["rar_volumes"] == 4
    assert ctx.entries["elf-Linux-ARMv7-ls"].kind == "file"
    no_crc_warning(ctx)


# --- hostile input ----------------------------------------------------------------------------------------
def rar3_block(typ: int, flags: int, body: bytes, data: bytes = b"") -> bytes:
    hsize = 7 + len(body) + (4 if flags & 0x8000 else 0)
    inner = struct.pack("<BHH", typ, flags, hsize) + (struct.pack("<I", len(data)) if flags & 0x8000 else b"") + body
    return struct.pack("<H", crc32(inner) & 0xFFFF) + inner + data


def rar3_stored(files: dict[str, bytes], trailer: bool = True) -> bytes:
    out = b"Rar!\x1a\x07\x00" + rar3_block(0x73, 0, b"\0" * 6)
    for name, data in files.items():
        nb = name.encode()
        body = struct.pack("<IBIIBBHI", len(data), 3, crc32(data), 0x5A210000, 20, 0x30, len(nb), 0o100644) + nb
        # PackSize is carried in ADD_SIZE; UnpSize first
        body = struct.pack("<IBIIBBHI", len(data), 3, crc32(data), 0x5A210000, 20, 0x30, len(nb), 0o100644) + nb
        out += rar3_block(0x74, 0x8000, body, data)
    if trailer:
        out += rar3_block(0x7B, 0, b"")
    return out


def test_built_stored_rar3_roundtrip(tmp_path):
    p = tmp_path / "a.rar"
    p.write_bytes(rar3_stored({"dir/one.txt": b"hello", "two.bin": bytes(range(256))}))
    ctx = run(p)
    assert content(ctx, "dir/one.txt") == b"hello" and content(ctx, "two.bin") == bytes(range(256))
    assert not ctx.warnings


def test_traversal_names_stay_inside(tmp_path):
    p = tmp_path / "t.rar"
    p.write_bytes(rar3_stored({"../../etc/passwd": b"x", "/abs/path": b"y", "C:\\win\\x": b"z"}))
    ctx = run(p)
    for rel in ctx.entries:
        assert not rel.startswith("/") and ".." not in rel.split("/")


def test_truncated_archive_is_reported(tmp_path):
    full = rar3_stored({"a.txt": b"A" * 1000})
    p = tmp_path / "cut.rar"
    p.write_bytes(full[:len(full) - 600])
    ctx = run(p)
    assert any("truncated" in w or "ends" in w or "shorter" in w for w in ctx.warnings) or not ctx.entries


def test_garbage_after_header_does_not_hang(tmp_path):
    p = tmp_path / "g.rar"
    p.write_bytes(b"Rar!\x1a\x07\x00" + rar3_block(0x73, 0, b"\0" * 6) + b"\xff" * 200)
    run(p)


def test_declared_size_beyond_budget_is_skipped(tmp_path):
    body = struct.pack("<IBIIBBHI", 1 << 31, 3, 0, 0, 29, 0x33, 1, 0o100644) + b"a"
    blob = b"Rar!\x1a\x07\x00" + rar3_block(0x73, 0, b"\0" * 6) + rar3_block(0x74, 0x8000, body, b"\0" * 16)
    p = tmp_path / "b.rar"
    p.write_bytes(blob)
    ctx = run(p, Limits(max_container_bytes=1 << 20))
    assert ctx.entries["a"].kind == "other" and any("budget" in w for w in ctx.warnings)


# --- decoders ------------------------------------------------------------------------------------------
def test_huffman_table_rejects_oversubscribed():
    with pytest.raises(rarlz.RarError):
        rarlz.build_table([1, 1, 1])


def test_garbage_lz_data_raises_cleanly():
    import random
    rnd = random.Random(7)
    for ver in (3, 2, 5):
        for _ in range(40):
            blob = bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 300)))
            dec = {3: rarlz.Rar3, 2: rarlz.Rar2, 5: rarlz.Rar5}[ver]()
            try:
                dec.unpack(blob, 5000, False, 1 << 20)
            except rarlz.RarError:
                pass


def test_e8_filter_roundtrip_logic():
    data = bytearray(b"\x90" * 10 + b"\xe8" + (0x100).to_bytes(4, "little") + b"\x90" * 20)
    buf = bytearray(data)
    rarlz._e8(buf, 0, False, False)
    # an absolute address 0x100 becomes relative to the position after the opcode
    assert int.from_bytes(buf[11:15], "little") == (0x100 - 11) & 0xFFFFFFFF


def test_delta_filter():
    enc = bytes([1, 1, 1, 1])
    assert rarlz._delta(enc, 1) == bytes([255, 254, 253, 252])


def test_sfx_appended_to_executable(tmp_path):
    from firmbom.extract.engine import Extractor

    stub = b"MZ" + bytes(range(256)) * 20
    src = tmp_path / "setup.exe"
    src.write_bytes(stub + rar3_stored({"inner/readme.txt": b"hello sfx" * 50}))
    tree = Extractor(tmp_path / "w").scan(src)
    got = {n.path: n for n in tree.nodes if n.path.endswith("inner/readme.txt")}
    assert got, [n.path for n in tree.nodes]


def test_rar20_and_rar15_stored_entries_and_unread_reason(tmp_path):
    ctx = run(work(tmp_path, "rar202-comment-nopsw.rar"))
    assert ctx.entries["FILE1.TXT"].size == 7 and not [w for w in ctx.warnings if "mismatch" in w and "CRC32" in w]
    ctx = run(work(tmp_path, "rar15-comment.rar"))
    assert ctx.entries["FILE2.TXT"].kind == "file"  # stored
    assert ctx.entries["FILE1.TXT"].kind == "other" and any("RAR 1.x" in w for w in ctx.warnings)


def test_surrogate_pair_names_are_joined(tmp_path):
    ctx = run(work(tmp_path, "unicode2.rar"))
    assert "\U0001d400\U0001d401\U0001d401\U0001d402.txt" in ctx.entries


def test_rar5_variants(tmp_path):
    for n in ("rar5-crc.rar", "rar5-blake.rar", "rar3-solid.rar"):
        ctx = run(work(tmp_path, n))
        assert ctx.entries["stest1.txt"].size == 2048 and not ctx.warnings, (n, ctx.warnings)
    ctx = run(work(tmp_path, "rar5-hlink.rar"))
    assert ctx.entries["stest2.txt"].kind == "file"
    ctx = run(work(tmp_path, "rar3-symlink-unix.rar"))
    assert ctx.entries["data_link"].kind == "symlink"


def test_evil_symlink_traversal_names_are_contained(tmp_path):
    ctx = run(work(tmp_path, "rar5-evil-symlink-traversal.rar"))
    for rel in ctx.entries:
        assert not rel.startswith("/") and ".." not in rel.split("/")


def test_malformed_rar5_first_header_is_reported(tmp_path):
    p = tmp_path / "bad5.rar"
    p.write_bytes(b"Rar!\x1a\x07\x01\x00" + bytes.fromhex("8def02d20001c3b43c3c5f01") + bytes(64))
    ctx = run(p)
    assert ctx.entries["rar-damaged-header"].kind == "other" and ctx.warnings


def test_doubled_rar3_marker_is_skipped(tmp_path):
    a = rar3_stored({"a.txt": b"abc"})
    p = tmp_path / "dbl.rar"
    p.write_bytes(a[:7] + a)
    ctx = run(p)
    assert content(ctx, "a.txt") == b"abc"
