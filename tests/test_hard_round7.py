"""Hostile-input limits for the round 5 and 6 readers (harden lane, round 7): ZFS, LVM2 volume-group sets, ZPAQ, UEFI
terse executables, the carve-only PNG and JPEG recognisers and the named leaf formats (``leaf_format``: Android binary
XML, resource tables, DER, Java serialization), plus the Quantum codec.

Same promises and helpers as ``test_hard_round4.py`` .. ``test_hard_round6.py``: header words replaced by absurd
lengths, cuts at header boundaries, the image repeated and buried under compression layers, noise behind the first
bytes (nothing may be unpacked from it). Every case starts from a committed fuzz seed
(tests/fixtures/hard/seeds/<handler>/). ``FIRMBOM_HARD_FULL=1`` sweeps every header word."""

from __future__ import annotations

import gzip
import io
import random
import struct
import time
import zipfile

import pytest
import test_hard_round4 as R4

from bench.fuzzall.driver import committed_seeds

# name -> (seed handler, seed index, scanned file name, [(start, length)] header regions swept word by word)
CASES = {
    "zfs": ("zfs", 0, "pool.img", [(16384, 256), (131072, 256)]),
    "lvm2-vg-set": ("lvm2-vg-set", 0, "vg.lvmset", [(512, 128), (4096, 512)]),
    "zpaq": ("zpaq", 1, "arc.zpaq", [(0, 96)]),
    "uefi-te": ("uefi-te", 0, "pei.te", [(0, 64)]),
}
SWEEP = sorted(CASES)


def _data(case: str) -> bytes:
    h, i, _, _ = CASES[case]
    return committed_seeds(h)[i]


@pytest.mark.parametrize("case", SWEEP)
def test_seed_scans_without_a_finding(tmp_path, case):
    tree, secs = R4.run(tmp_path, _data(case), CASES[case][2], "base")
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
    if case in HEADER_ONLY:
        return
    assert not members, f"{case}: noise behind the first 48 bytes yielded {[n.path for n in members][:3]}"


# uefi-te: the whole header (40 bytes) fits in the 48 bytes kept; a terse executable with no section table is named
# from it and what follows is its opaque body.
HEADER_ONLY = {"uefi-te"}


# ---- carve-only recognisers and named leaves: deterministic mutation, in process --------------------------------------


def _png(width: int = 3, height: int = 2) -> bytes:
    import zlib

    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    raw = b"".join(b"\x00" + b"\x7f" * (width * 3) for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def _jpeg() -> bytes:
    from pathlib import Path
    tile = (Path(__file__).parent / "fixtures" / "aaos6" / "geoid-tile.pb").read_bytes()
    return tile[6:6 + 11617]


def _mutants(seed: bytes, n: int, rng: random.Random):
    for _ in range(n):
        b = bytearray(seed)
        kind = rng.randrange(4)
        if kind == 0:
            b[rng.randrange(len(b))] = rng.randrange(256)
        elif kind == 1:
            at = rng.randrange(len(b))
            b[at:at + 4] = rng.choice((b"\xff\xff\xff\xff", b"\x7f\xff\xff\xff", b"\x00\x00\x00\x00", b"\x80\x00\x00\x00"))
        elif kind == 2:
            b = b[:rng.randrange(1, len(b))]
        else:
            at = rng.randrange(len(b))
            b[at:at] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 9)))
        yield bytes(b)


@pytest.mark.parametrize("which", ["png", "jpeg"])
def test_image_carvers_never_raise_and_never_claim_more_than_the_blob(which):
    from firmbom.extract.handlers.aaos6_images import jpeg_length, png_length
    fn, seed = (png_length, _png()) if which == "png" else (jpeg_length, _jpeg())
    rng = random.Random(7)
    t0 = time.monotonic()
    claimed = 0
    for i, m in enumerate(_mutants(seed, 600 if which == "png" else 300, rng)):
        pre = bytes(range(1, 40))
        blob = pre + m + pre
        n = fn(io.BytesIO(blob), len(pre), len(blob))
        assert n is None or 0 < n <= len(blob) - len(pre), (which, i, n)
        claimed += n is not None
    assert time.monotonic() - t0 < 60
    assert claimed < 600  # the mutants must not all be accepted


def test_named_leaf_formats_never_raise_on_mutated_headers():
    from firmbom.extract.identify import leaf_format
    axml = (struct.pack("<HHI", 3, 8, 0) + struct.pack("<HHIIIIII", 1, 28, 40, 0, 0, 0, 0, 0))
    axml = struct.pack("<HHI", 3, 8, 8 + len(axml) - 8 + 12) + axml[8:] + bytes(12)
    arsc = struct.pack("<HHII", 2, 12, 12 + 28, 0) + struct.pack("<HHIIIIII", 1, 28, 28, 0, 0, 0, 0, 0)
    der = b"\x30\x10" + b"\x02\x01\x05" * 5 + b"\x04\x01\x00"
    java = b"\xac\xed\x00\x05" + b"\x73\x72\x00\x04Acme" + bytes(40)
    rng = random.Random(11)
    for seed in (axml, arsc, der, java):
        for m in _mutants(seed, 400, rng):
            for size in (None, len(m), len(m) + 7, 1 << 40):
                r = leaf_format(m, size) if size is not None else leaf_format(m)
                assert r is None or isinstance(r, str)


# ---- bomb limits -------------------------------------------------------------------------------------------------


def test_zpaq_400_mib_of_zeros_in_1138_bytes_is_stopped_by_the_ratio_guard(tmp_path):
    """``zpaq`` 7.15 ``a -m1`` of 400 MB of zeros (tests/fixtures/hard/README.md): the guard stops it and says so."""
    from pathlib import Path
    data = (Path(__file__).parent / "fixtures" / "hard" / "zpaq_bomb_400m.zpaq").read_bytes()
    tree, secs = R4.run(tmp_path, data, "bomb.zpaq", "bomb")
    R4.check(tree, secs, "zpaq bomb", R4.TIME)
    assert tree.stats.limits_hit and all("ratio" in x for x in tree.stats.limits_hit), tree.stats.limits_hit
    assert max((n.size or 0) for n in tree.nodes) < 1 << 20  # nothing near the 400 MB was written


def test_quantum_codec_stops_at_its_output_limit_and_on_hostile_streams():
    from firmbom.extract.codecs import CodecError, OutputLimit, quantum
    with pytest.raises(OutputLimit):
        quantum.decompress(b"\x00" * 64, 21, 1 << 40, max_out=1 << 20)
    rng = random.Random(3)
    t0 = time.monotonic()
    for i in range(200):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 4096)))
        bits = rng.randrange(10, 22)
        try:
            out = quantum.decompress(data, bits, rng.choice((1, 100, 32768, 1 << 20)), max_out=1 << 21)
            assert len(out) <= 1 << 21
        except (CodecError, OutputLimit):
            pass
        except ValueError:  # bad window size is a typed refusal too
            pass
    assert time.monotonic() - t0 < 60
