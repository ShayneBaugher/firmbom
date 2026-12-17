"""Hostile-input limits for the round 5 readers (harden lane, round 6): FMP authenticated images, Intel FPT and CPD,
Chromium .pak, RAR volume sets (the ``FBRARSET`` envelope), LVM2 physical volumes, wear-levelled FAT, SquashFS
``zlqs`` and aPLib ``AP32``.

Same promises and helpers as ``test_hard_round4.py`` / ``test_hard_round5.py``: header words replaced by absurd
lengths, cuts at header boundaries, the image repeated and buried under compression layers, noise behind the first
bytes (nothing may be unpacked from it). Every case starts from a committed fuzz seed
(tests/fixtures/hard/seeds/<handler>/). ``FIRMBOM_HARD_FULL=1`` sweeps every header word."""

from __future__ import annotations

import gzip
import io
import struct
import zipfile

import pytest
import test_hard_round4 as R4

from bench.fuzzall.driver import committed_seeds

# name -> (seed handler, seed index, scanned file name, [(start, length)] header regions swept word by word)
CASES = {
    "fmp-auth": ("fmp-auth-image", 0, "fmp.bin", [(0, 256)]),
    "intel-fpt": ("intel-fpt", 0, "me.bin", [(0, 192)]),
    "intel-cpd": ("intel-cpd", 0, "me.cpd", [(0, 192)]),
    "chromium-pak": ("chromium-pak", 1, "resources.pak", [(0, 134)]),
    "rar-volume-set": ("rar-volume-set", 1, "rel.rarset", [(0, 64), (7000, 80)]),
    "lvm2-pv": ("lvm2-pv", 1, "pv.img", [(512, 128), (4096, 512)]),
    "wl-fat": ("wl-fat", 1, "wl.bin", [(-4096, 4096)]),
    "squashfs-zlqs": ("squashfs-zlqs", 1, "root.squashfs", [(0, 128)]),
    "aplib-ap32": ("aplib-ap32", 1, "fw.ap32", [(0, 64)]),
}
SWEEP = sorted(CASES)


def _data(case: str) -> bytes:
    h, i, _, _ = CASES[case]
    return committed_seeds(h)[i]


@pytest.mark.parametrize("case", SWEEP)
def test_seed_scans_without_a_finding(tmp_path, case):
    data = _data(case)
    tree, secs = R4.run(tmp_path, data, CASES[case][2], "base")
    R4.check(tree, secs, f"{case} unmodified", R4.TIME)


@pytest.mark.parametrize("case", SWEEP)
def test_header_words_set_to_absurd_values_never_crash_or_balloon(tmp_path, case):
    data = _data(case)
    spec = CASES[case][3]
    muts = [(at, v) for s, n in R4.regions(data, spec) for at in range(s - s % 4, s + n - 3, 4)
            for v in ((0xFFFFFFFF, 0x7FFFFFFF, 0x80000000) if R4.FULL else (0xFFFFFFFF if (at // 4) % 2 else 0x7FFFFFFF,))]
    done = 0
    for at, v in R4._sample(muts, len(data)):
        bad = data[:at] + struct.pack("<I", v) + data[at + 4:]
        tree, secs = R4.run(tmp_path, bad, CASES[case][2], f"w{done % 2}")
        R4.check(tree, secs, f"{case} word@{at}={v:#x}", R4.TIME)
        done += 1
    assert done


@pytest.mark.parametrize("case", SWEEP)
def test_cut_at_header_boundaries_is_typed_and_bounded(tmp_path, case):
    data = _data(case)
    cuts = sorted({c for s, n in R4.regions(data, CASES[case][3]) for c in range(s, s + n + 1, 16) if 0 < c < len(data)}
                  | {len(data) - 1, len(data) // 2})
    for i, c in enumerate(R4._sample(cuts, len(data))):
        tree, secs = R4.run(tmp_path, data[:c], CASES[case][2], f"c{i % 2}")
        R4.check(tree, secs, f"{case} cut@{c}", R4.TIME)


@pytest.mark.parametrize("case", SWEEP)
def test_repeated_and_nested_copies_are_bounded(tmp_path, case):
    """The image twice back to back (a quine-like duplicate), then under gzip and zip layers up to the depth limit."""
    data = _data(case)
    name = CASES[case][2]
    tree, secs = R4.run(tmp_path, data + data, name, "dup")
    R4.check(tree, secs, f"{case} duplicated", R4.TIME)
    deep = data
    for i in range(14):
        if i % 2:
            bio = io.BytesIO()
            with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("layer.bin", deep)
            deep = bio.getvalue()
        else:
            deep = gzip.compress(deep, 1, mtime=0)
    tree, secs = R4.run(tmp_path, deep, "nested.bin", "deep")
    R4.check(tree, secs, f"{case} nested", 90.0)


@pytest.mark.parametrize("case", SWEEP)
def test_random_noise_with_the_first_bytes_of_the_image_is_not_a_format(tmp_path, case):
    data = _data(case)
    noise = bytearray()
    x = 98765
    for _ in range(64 << 10):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        noise.append((x >> 16) & 0xFF)
    tree, secs = R4.run(tmp_path, data[:48] + bytes(noise), CASES[case][2], "noise")
    R4.check(tree, secs, f"{case} noise", R4.TIME)
    members = [n for n in tree.nodes if n.parent is not None and n.kind == "file"]
    if case in HEADER_ONLY:  # named from a header that fits in 48 bytes; what follows is the format's opaque body
        return
    if case in CARVED_SIGNATURE:  # the 48 bytes hold a whole RAR signature: carved and reported, never read
        assert all(n.meta.get("unextracted") for n in members), [n.path for n in members][:3]
        return
    assert not members, f"{case}: noise behind the first 48 bytes yielded {[n.path for n in members][:3]}"


# fmp-auth-image: GUID, revision, type and the start of the PKCS#7 sequence are all inside the first 48 bytes, and
# the signature and payload that follow are opaque by design (the signature is not verified).
HEADER_ONLY = {"fmp-auth"}
# rar-volume-set: the first volume's RAR signature sits at 0x20 of the envelope, inside the 48 bytes kept.
CARVED_SIGNATURE = {"rar-volume-set"}


def test_squashfs_lzma_block_headers_do_not_reserve_a_dictionary_each(tmp_path):
    """A 200-byte image (found by bench.fuzzall) made the legacy reader hold a 64 MiB LZMA dictionary per failed
    codec attempt: over a gigabyte. The dictionary is now sized by the block's output, and failures keep no frames."""
    import tracemalloc
    from pathlib import Path

    from firmbom.extract.engine import Extractor
    data = (Path(__file__).parent / "fixtures" / "hard" / "zlqs_lzma_dict.bin").read_bytes()
    p = tmp_path / "root.squashfs"
    p.write_bytes(data)
    tracemalloc.start()
    try:
        Extractor(tmp_path / "w", isolate=False).scan(p)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 64 << 20, peak
