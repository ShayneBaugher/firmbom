"""Round 13 engine lane: delta operations of an Android update payload applied to a base image beside the payload."""

from __future__ import annotations

import bz2
import hashlib
import random
import shutil
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import eng13_bspatch as bsp

FIX = Path(__file__).parent / "fixtures" / "eng13"
NEW_SHA = "9bf6f37edaf7b2cceaab9c783504082ee05ad6a2eb4f604c6ff3bb600280f073"
BASE_SHA = "cb769ec7532fad5b755a45a4d84a53a2648b865fda20d24566471aea80b3b42a"


def scan(tmp: Path, name: str = "payload.bin"):
    return Extractor(tmp / "work", isolate=False).scan(tmp / name)


def stage(tmp: Path, base: bytes | None = None, base_name: str = "system.img") -> None:
    shutil.copy(FIX / "acme_delta_payload.bin", tmp / "payload.bin")
    if base is not None:
        (tmp / base_name).write_bytes(base)


def ota(tree) -> dict:
    return tree.nodes[0].meta["format_info"]["ota"]


def test_base_beside_the_payload_rebuilds_the_partition(tmp_path):
    base = (FIX / "acme_base_system.img").read_bytes()
    assert hashlib.sha256(base).hexdigest() == BASE_SHA
    stage(tmp_path, base)
    t = scan(tmp_path)
    (part,) = ota(t)["partitions"]
    assert part["verified"] and part["base_image"] == "system.img"
    assert part["source_hashes_checked"] == 5 and part["source_hashes_mismatch"] == 0
    img = [n for n in t.nodes if n.path.endswith("system.img")]
    assert [n.sha256 for n in img] == [NEW_SHA]
    assert not ota(t)["closed"]


def test_base_under_another_name_is_found_by_its_hash(tmp_path):
    stage(tmp_path, (FIX / "acme_base_system.img").read_bytes(), "old-build.bin")
    (tmp_path / "notes.txt").write_text("unrelated")
    t = scan(tmp_path)
    assert ota(t)["partitions"][0]["base_image"] == "old-build.bin"


def test_no_base_names_what_is_needed(tmp_path):
    stage(tmp_path)
    t = scan(tmp_path)
    (c,) = ota(t)["closed"]
    assert BASE_SHA in c["reason"] and "SOURCE_BSDIFF" in c["reason"] and "BROTLI_BSDIFF" in c["reason"]
    assert "which is not in the payload" in c["reason"]  # nothing beside the input: the reason is the old one
    assert not ota(t)["partitions"]


def test_a_file_of_the_right_size_and_the_wrong_hash_is_not_the_base(tmp_path):
    base = bytearray((FIX / "acme_base_system.img").read_bytes())
    base[1000] ^= 1
    stage(tmp_path, bytes(base))
    t = scan(tmp_path)
    (c,) = ota(t)["closed"]
    assert "1 hashed" in c["reason"]
    assert not [n for n in t.nodes if n.path.endswith("system.img") and n.parent == 0 and n.sha256 == NEW_SHA]


def test_a_damaged_patch_blob_does_not_emit_a_partition(tmp_path):
    stage(tmp_path, (FIX / "acme_base_system.img").read_bytes())
    data = bytearray((tmp_path / "payload.bin").read_bytes())
    data[-100] ^= 0xFF  # inside the last operation blobs
    (tmp_path / "payload.bin").write_bytes(bytes(data))
    t = scan(tmp_path)
    assert ota(t)["closed"] and "SHA-256" in ota(t)["closed"][0]["reason"] or "not rebuilt" in ota(t)["closed"][0]["reason"]
    assert not ota(t)["partitions"]


def test_a_payload_inside_a_zip_does_not_look_beside_itself(tmp_path):
    import zipfile
    stage(tmp_path, (FIX / "acme_base_system.img").read_bytes())
    with zipfile.ZipFile(tmp_path / "ota.zip", "w") as z:
        z.write(tmp_path / "payload.bin", "payload.bin")
    t = Extractor(tmp_path / "work", isolate=False).scan(tmp_path / "ota.zip")
    pl = [n for n in t.nodes if n.fmt == "android-ota"]
    assert pl and pl[0].meta["format_info"]["ota"]["closed"]


def test_mutated_payloads_never_crash_the_scan(tmp_path):
    rng = random.Random(5)
    pay = (FIX / "acme_delta_payload.bin").read_bytes()
    (tmp_path / "system.img").write_bytes((FIX / "acme_base_system.img").read_bytes())
    for _ in range(20):
        b = bytearray(pay)
        for _k in range(rng.choice((1, 4, 16))):
            b[rng.randrange(24, len(b))] ^= 1 << rng.randrange(8)
        (tmp_path / "payload.bin").write_bytes(bytes(b))
        t = scan(tmp_path)
        assert not t.stats.errors


# ------------------------------------------------------------------------------------------------- bspatch

def _offt(x: int) -> bytes:
    return struct.pack("<Q", x if x >= 0 else (-x) | (1 << 63))


def bsdiff40(ctrl: list[tuple[int, int, int]], diff: bytes, extra: bytes, new_size: int) -> bytes:
    c = b"".join(_offt(a) + _offt(b) + _offt(z) for a, b, z in ctrl)
    cz, dz, ez = bz2.compress(c), bz2.compress(diff), bz2.compress(extra)
    return b"BSDIFF40" + _offt(len(cz)) + _offt(len(dz)) + _offt(new_size) + cz + dz + ez


def run(old: bytes, patch: bytes) -> bytes:
    import io
    out = bytearray()
    bsp.apply(io.BytesIO(old), len(old), patch, out.extend)
    return bytes(out)


def test_add_bytes_is_bytewise_addition_mod_256():
    rng = random.Random(1)
    for n in (1, 7, 64, 1000):
        a, b = bytes(rng.randrange(256) for _ in range(n)), bytes(rng.randrange(256) for _ in range(n))
        assert bsp.add_bytes(a, b) == bytes((x + y) & 255 for x, y in zip(a, b))


def test_hand_built_patch_with_diff_extra_and_seek():
    old = bytes(range(100))
    diff = bytes([1] * 10) + bytes([0] * 5)
    patch = bsdiff40([(10, 3, 5), (5, 0, 0)], diff, b"XYZ", 18)
    got = run(old, patch)
    # first 10 bytes: old[0:10] + 1; "XYZ"; old pos is 10 + 5 = 15: old[15:20] + 0
    assert got == bytes(range(1, 11)) + b"XYZ" + bytes(range(15, 20))[:5]


def test_diff_bytes_outside_the_old_file_are_copied():
    patch = bsdiff40([(6, 0, -3)], bytes([9] * 6), b"", 6)
    assert run(b"\x01\x02\x03", patch) == bytes([10, 11, 12, 9, 9, 9])


def test_bad_patches_raise_patch_error_and_do_not_hang():
    good = bsdiff40([(4, 0, 0)], b"abcd", b"", 4)
    for bad in (good[:20], good[:40], b"BSDIFF41" + good[8:], b"BSDF2\x00\x01\x01" + good[8:],
                bsdiff40([(1 << 40, 0, 0)], b"x", b"", 1 << 40),
                bsdiff40([(0, 0, 0)] * 50, b"", b"", 10)):
        with pytest.raises(bsp.PatchError):
            run(b"0123", bad)


def test_a_flood_of_empty_control_entries_is_bounded():
    n = 100_000
    patch = bsdiff40([(0, 0, 0)] * n, b"", b"", 1)
    with pytest.raises(bsp.PatchError):
        run(b"0", patch)
