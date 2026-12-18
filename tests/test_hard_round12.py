"""Hostile-input limits for the round 11 readers (harden lane, round 12): 7z coder chains with a filter, zstd patch-from
frames, CHM, ArduPilot packages, empty U-Boot images and the btrfs device-set envelope.

Same helpers and promises as ``test_hard_round4.py`` (no crash, bounded time and output, no path that leaves the tree).
Inputs come from committed fixtures and seeds or are built in process; nothing large is committed."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import random
import struct
import zlib
from pathlib import Path

import pytest
import test_hard_round4 as R4

from firmbom.extract.handlers import cod11_chm

FIXT = Path(__file__).parent / "fixtures"
HARD = FIXT / "hard"
SEEDS = HARD / "seeds"


def _seed(handler: str, name: str) -> bytes:
    p = SEEDS / handler / f"{name}.bin"
    return p.read_bytes() if p.exists() else gzip.decompress((SEEDS / handler / f"{name}.bin.gz").read_bytes())


# ---- 7z: a coder chain must not produce more than its header says -----------------------------------------------


def _lie_about_sizes(archive: bytes, claimed: int, stated: int) -> bytes:
    """The plain (unencoded) header of a 7z archive with every 4-byte number ``claimed`` replaced by ``stated`` (the
    start header and the next-header CRC are redone)."""
    d = bytearray(archive)
    off, ln = struct.unpack_from("<QQ", d, 12)
    h = bytearray(d[32 + off:32 + off + ln])
    pat = b"\xf0" + struct.pack("<I", claimed)
    assert pat in h
    h = h.replace(pat, b"\xf0" + struct.pack("<I", stated))
    d[32 + off:32 + off + ln] = h
    struct.pack_into("<I", d, 28, zlib.crc32(h))
    struct.pack_into("<I", d, 8, zlib.crc32(bytes(d[12:32])))
    return bytes(d)


@pytest.mark.parametrize("fixture", ["7z-filter-first-300m.7z", "7z-staged-300m.7z"])
def test_7z_stage_that_inflates_past_its_stated_size_is_stopped(tmp_path, fixture):
    """300,000,000 zeros as a 246-byte bzip2 stream behind a BCJ coder, in the two chain orders; the header states
    100 bytes. The staged decoder used to keep the whole 300 MB of the first stage (peak memory twice that)."""
    good = (HARD / fixture).read_bytes()
    bad = _lie_about_sizes(good, 300_000_000, 100)
    tree, secs = R4.run(tmp_path, bad, "x.7z")
    R4.check(tree, secs, fixture, 40.0)
    assert sum(n.size or 0 for n in tree.nodes if n.kind == "file" and n.parent is not None) <= 1 << 20
    warns = " ".join(str(w) for n in tree.nodes for w in n.meta.get("warnings") or [])
    assert "more than its stated size" in warns


def test_7z_intermediate_size_over_the_budget_is_a_limit(tmp_path):
    """The final size is small, an intermediate coder claims 4 GiB: refused before any decoding."""
    good = (HARD / "7z-staged-300m.7z").read_bytes()
    d = bytearray(good)
    off, ln = struct.unpack_from("<QQ", d, 12)
    h = bytearray(d[32 + off:32 + off + ln])
    pat = b"\xf0" + struct.pack("<I", 300_000_000)
    i = h.index(pat)  # the first of the two sizes (the filter's output)
    h[i:i + 5] = b"\xf0" + struct.pack("<I", 0xFFFFFFFF)
    d[32 + off:32 + off + ln] = bytes(h)
    struct.pack_into("<I", d, 28, zlib.crc32(h))
    struct.pack_into("<I", d, 8, zlib.crc32(bytes(d[12:32])))
    tree, secs = R4.run(tmp_path, bytes(d), "x.7z")
    R4.check(tree, secs, "7z intermediate claim", 30.0)
    assert sum(n.size or 0 for n in tree.nodes if n.kind == "file" and n.parent is not None) <= 1 << 20


# ---- zstd patch-from frames --------------------------------------------------------------------------------------


def _patch_frame_with_window(window_byte: int) -> bytes:
    """``nocs.zst`` (a ``zstd --patch-from`` frame with a checksum and a window descriptor) with another window."""
    d = bytearray((FIXT / "cod11" / "zstd_patch" / "nocs.zst").read_bytes())
    d[5] = window_byte
    return bytes(d)


def test_many_patch_frames_with_a_128_mib_window_are_probed_in_time(tmp_path):
    """60 copies of one frame whose window descriptor says 128 MiB: the engine carves at every copy and the probe
    decodes against a zero reference as long as the window. The reference was rebuilt for every probe (0.1 s each, the
    probe count grows with the square of the copies: 200 copies took 326 s); it is built once now."""
    tree, secs = R4.run(tmp_path, _patch_frame_with_window(0x88) * 60, "p.zst")
    R4.check(tree, secs, "60 patch frames, 128 MiB window", 40.0)


def test_patch_frame_window_over_the_decoder_limit_is_not_probed(tmp_path):
    tree, secs = R4.run(tmp_path, _patch_frame_with_window(0xF8) * 40, "p.zst")  # window 2**41 claimed
    R4.check(tree, secs, "patch frames with a huge window", 20.0)


def test_patch_frame_beside_sixteen_large_references_ends_in_time(tmp_path):
    d = tmp_path / "set"
    d.mkdir()
    (d / "p.zst").write_bytes((FIXT / "cod11" / "zstd_patch" / "default.zst").read_bytes())
    for i in range(16):
        (d / f"r{i}.bin").write_bytes(bytes([i]) * (24 << 20))
    from firmbom.extract.engine import Extractor
    import time
    t = time.time()
    tree = Extractor(tmp_path / "w", R4.LIM).scan(d / "p.zst")
    R4.check(tree, time.time() - t, "patch frame, 16 references of 24 MiB", 60.0)


# ---- CHM ---------------------------------------------------------------------------------------------------------

CHM = (FIXT / "cod11" / "chm" / "small.chm").read_bytes()


def _chm_dir_chunk(entries: list[tuple[str, int, int, int]], free: int | None = None) -> bytes:
    def enc(v: int) -> bytes:
        out = [v & 0x7F]
        v >>= 7
        while v:
            out.append(0x80 | (v & 0x7F))
            v >>= 7
        return bytes(reversed(out))

    body = b"".join(enc(len(n.encode())) + n.encode() + enc(s) + enc(o) + enc(ln) for n, s, o, ln in entries)
    assert 20 + len(body) <= 4096
    ch = b"PMGL" + struct.pack("<IIii", 4096 - 20 - len(body) if free is None else free, 0, -1, -1) + body
    return ch + bytes(4096 - len(ch))


def _chm_entries() -> list[tuple[str, int, int, int]]:
    f = io.BytesIO(CHM)
    hd = cod11_chm._Header(f, 0, len(CHM))
    return cod11_chm._entries(f, 0, hd, None)[0]


def test_chm_directory_naming_one_big_range_many_times_stays_inside_the_budget(tmp_path):
    """274 entries that all point at the 221,784-byte ``big.txt`` of a 50 KB file: 60 MB of members from one range
    (a ratio of 1,200 to one). Legal under the engine's ratio policy (as for ext, FAT or ISO); must end in time."""
    ents = _chm_entries()
    extra = [(f"/d{i}", 1, 44574, 221784) for i in range(270)]
    bad = bytearray(CHM)
    bad[204:204 + 4096] = _chm_dir_chunk(ents + extra)
    tree, secs = R4.run(tmp_path, bytes(bad), "x.chm")
    R4.check(tree, secs, "chm repeated range", 40.0)


@pytest.mark.parametrize("usize", [1 << 20, 1 << 40, (1 << 63) - 1, (1 << 64) - 1])
def test_chm_reset_table_claiming_a_huge_uncompressed_size_is_refused(tmp_path, usize):
    at = 4300 + 4499  # content offset + ResetTable offset (small.chm)
    assert struct.unpack_from("<II", CHM, at)[0] == 2  # reset table version
    bad = bytearray(CHM)
    struct.pack_into("<Q", bad, at + 16, usize)
    tree, secs = R4.run(tmp_path, bytes(bad), "x.chm")
    R4.check(tree, secs, f"chm usize {usize}", 20.0)


def test_chm_header_words_set_to_absurd_values_never_crash(tmp_path):
    muts = [(at, v) for at in range(0, 0x60, 4) for v in (0xFFFFFFFF, 0x7FFFFFFF, 0)]
    muts += [(at, 0xFFFFFFFF) for at in range(120, 120 + 0x54, 4)]
    rnd = random.Random(12)
    for i, (at, v) in enumerate(rnd.sample(muts, 16)):
        bad = CHM[:at] + struct.pack("<I", v) + CHM[at + 4:]
        tree, secs = R4.run(tmp_path, bad, "x.chm", f"w{i % 2}")
        R4.check(tree, secs, f"chm word@{at}={v:#x}", 30.0)


def test_chm_cut_everywhere_that_matters_is_typed(tmp_path):
    for i, c in enumerate((0x30, 0x58, 0x60, 120, 204, 4000, 4300, 4400, 8800, 8900, 20000, len(CHM) - 1)):
        tree, secs = R4.run(tmp_path, CHM[:c], "x.chm", f"c{i % 2}")
        R4.check(tree, secs, f"chm cut@{c}", 30.0)


def test_chm_random_noise_behind_the_head_is_not_a_format(tmp_path):
    rnd = random.Random(5)
    data = CHM[:0x60] + bytes(rnd.randrange(256) for _ in range(64 << 10))
    tree, secs = R4.run(tmp_path, data, "x.chm")
    R4.check(tree, secs, "chm noise", 20.0)


def test_chm_lzx_stream_flipped_bytes_end_typed(tmp_path):
    """In-process mutation of the compressed section: 20 flipped bytes inside the LZX stream, fixed seed."""
    rnd = random.Random(21)
    for i in range(20):
        at = rnd.randrange(4300 + 4619, 4300 + 4619 + 41608)
        bad = bytearray(CHM)
        bad[at] ^= 1 << rnd.randrange(8)
        tree, secs = R4.run(tmp_path, bytes(bad), "x.chm", f"f{i % 2}")
        R4.check(tree, secs, f"chm flip@{at}", 30.0)


# ---- ArduPilot packages ------------------------------------------------------------------------------------------


def _apj(image: bytes, image_size: int | None = None, **extra) -> bytes:
    obj = {"board_id": 9, "magic": "APJFWv1", "image": base64.b64encode(zlib.compress(image)).decode(),
           "image_size": len(image) if image_size is None else image_size}
    obj.update(extra)
    return json.dumps(obj).encode()


def test_apj_that_inflates_to_gigabytes_is_bounded_by_image_size(tmp_path):
    """A 1 MB zlib stream of zeros (about 1 GB) with image_size 4096: inflation stops at image_size + 1."""
    bomb = zlib.compress(bytes(1 << 30), 9)
    data = json.dumps({"board_id": 9, "magic": "APJFWv1", "image": base64.b64encode(bomb).decode(),
                       "image_size": 4096}).encode()
    tree, secs = R4.run(tmp_path, data, "fw.apj")
    R4.check(tree, secs, "apj bomb", 30.0)
    assert not any(n.path.endswith("image.bin") for n in tree.nodes)


def test_apj_claiming_the_largest_image_with_a_tiny_stream_is_refused(tmp_path):
    data = _apj(b"\x00" * 64, image_size=256 << 20)
    tree, secs = R4.run(tmp_path, data, "fw.apj")
    R4.check(tree, secs, "apj big claim", 20.0)
    assert not any(n.path.endswith("image.bin") for n in tree.nodes)


@pytest.mark.parametrize("extra", [{"extf_image": "!!!", "extf_image_size": 4}, {"extf_image_size": -1},
                                   {"board_id": True}, {"image_size": 2.5}, {"image_size": "9"}])
def test_apj_with_odd_field_types_is_typed(tmp_path, extra):
    obj = json.loads(_apj(bytes(range(256))))
    obj.update(extra)
    tree, secs = R4.run(tmp_path, json.dumps(obj).encode(), "fw.apj")
    R4.check(tree, secs, f"apj {extra}", 20.0)


def test_apj_deeply_nested_json_is_not_a_crash(tmp_path):
    data = b'{"magic": "APJFWv1", "x": ' + b"[" * 100000 + b"]" * 100000 + b"}"
    tree, secs = R4.run(tmp_path, data, "fw.apj")
    R4.check(tree, secs, "apj nested json", 20.0)


def test_abin_with_a_wrong_md5_and_a_huge_header_line_is_typed(tmp_path):
    img = bytes(range(256)) * 64
    for i, head in enumerate((b"git version: " + b"x" * 5000 + b"\nMD5: " + hashlib.md5(img).hexdigest().encode() + b"\n--\n",
                              b"git version: abc\nMD5: " + b"0" * 32 + b"\n--\n",
                              b"git version: abc\nMD5: " + hashlib.md5(img).hexdigest().encode() + b"\n--\n")):
        tree, secs = R4.run(tmp_path, head + img, "fw.abin", f"a{i}")
        R4.check(tree, secs, f"abin {i}", 20.0)


# ---- U-Boot empty image ------------------------------------------------------------------------------------------


def _uimage_header(size: int, dcrc: int, typ: int = 5, name: bytes = b"acme") -> bytes:
    h = bytearray(struct.pack(">IIIIIIIBBBB32s", 0x27051956, 0, 0, size, 0x80008000, 0x80008000, dcrc, 5, 2, typ, 0, name))
    struct.pack_into(">I", h, 4, zlib.crc32(bytes(h)))
    return bytes(h)


@pytest.mark.parametrize("typ", range(0, 40, 3))
def test_header_only_uimage_of_any_type_opens_empty(tmp_path, typ):
    tree, secs = R4.run(tmp_path, _uimage_header(0, 0, typ), "x.img")
    R4.check(tree, secs, f"empty uimage type {typ}", 10.0)


@pytest.mark.parametrize("size,dcrc", [(0, 1), (0xFFFFFFFF, 0), (1, 0), (0x7FFFFFFF, 0xFFFFFFFF)])
def test_header_only_uimage_with_a_size_the_file_does_not_hold_is_typed(tmp_path, size, dcrc):
    tree, secs = R4.run(tmp_path, _uimage_header(size, dcrc), "x.img")
    R4.check(tree, secs, f"uimage size {size} crc {dcrc}", 10.0)


def test_a_multi_image_of_empty_images_is_bounded(tmp_path):
    """A type 4 (multi) image whose size table lists thousands of zero-length members."""
    n = 5000
    table = struct.pack(f">{n + 1}I", *([0] * n + [0]))
    data = _uimage_header(len(table), zlib.crc32(table), 4) + table
    tree, secs = R4.run(tmp_path, data, "multi.img")
    R4.check(tree, secs, "multi uimage", 20.0)


# ---- btrfs device-set envelope -----------------------------------------------------------------------------------


def test_btrfs_envelope_with_absurd_counts_and_lengths_is_typed(tmp_path):
    env = _seed("btrfs-device-set", "1")
    cases = [env[:8] + struct.pack("<II", 1, 0xFFFFFFFF) + env[16:],
             env[:8] + struct.pack("<II", 2, 2) + struct.pack("<QQ", 1 << 63, 1 << 63) + env[32:],
             env[:8] + struct.pack("<II", 2, 2) + struct.pack("<QQ", 0, 0) + env[32:],
             env[:8] + struct.pack("<II", 1, 64) + bytes(8 * 64) ,
             env[: len(env) // 2], env[:15], env[:16]]
    for i, bad in enumerate(cases):
        tree, secs = R4.run(tmp_path, bad, "x.btrfsset", f"e{i % 2}")
        R4.check(tree, secs, f"btrfs envelope case {i}", 30.0)


@pytest.mark.parametrize("seed", ["0", "1"])
def test_btrfs_set_mutants_never_crash(tmp_path, seed):
    """In-process mutation of the nonzero pages of the committed envelopes (the superblocks and the system chunk
    area): 1 to 4 overwrites of 8 bytes each, fixed seed."""
    env = _seed("btrfs-device-set", seed)
    pages = [i for i in range(0, len(env) - 4096, 4096) if any(env[i:i + 4096])]
    rnd = random.Random(1200 + int(seed))
    for i in range(14):
        bad = bytearray(env)
        for _ in range(rnd.choice((1, 2, 4))):
            at = rnd.choice(pages) + rnd.randrange(0, 4096 - 8)
            bad[at:at + 8] = rnd.choice((b"\xff" * 8, b"\x7f" + b"\xff" * 7, bytes(8), bytes([rnd.randrange(256)]) * 8))
        tree, secs = R4.run(tmp_path, bytes(bad), "x.btrfsset", f"m{i % 2}")
        R4.check(tree, secs, f"btrfs mutant {seed}/{i}", 40.0)


def test_7z_lzma1_stream_that_decodes_a_few_bytes_past_its_size_still_opens(tmp_path):
    """Regression of this lane's own stage cap: ``7z a -m0=LZMA -m1=BCJ`` (the filter runs over the packed stream
    first) holds an LZMA1 stream without an end marker, whose raw decoder yields one byte past the stated size. Found by
    the differential against 7-Zip 23.01 (24 archives, 3 of them failed); the member must equal 7-Zip's."""
    data = (HARD / "7z-lzma1-bcj-after.7z").read_bytes()
    tree, secs = R4.run(tmp_path, data, "x.7z")
    R4.check(tree, secs, "7z lzma1 bcj", 30.0)
    files = [n for n in tree.nodes if n.kind == "file" and n.parent is not None]
    # b.bin is an ELF with a second ELF appended; since round 13 the appended one is carved as its own member
    assert [(n.path.rsplit("/", 1)[-1], n.size) for n in files] == [("b.bin", 181696), ("@0x22be8.elf", 39384)]
    assert files[0].sha256 == "851152e3ca2ce65964fac25d29b7463b5bafbce8ed0eda669721b87e4a707415"
