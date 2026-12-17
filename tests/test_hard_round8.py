"""Hostile-input limits for the round 7 readers (harden lane, round 8): bcachefs, ZFS device sets, LVM thin pools
(inside the ``lvm2-pv`` handler), LZHAM and coreboot payload segments.

Same promises and helpers as ``test_hard_round4.py`` .. ``test_hard_round7.py``: header words replaced by absurd
lengths, cuts at header boundaries, the image repeated and buried under compression layers, noise behind the first
bytes (nothing may be unpacked from it). Every case starts from a committed fuzz seed
(tests/fixtures/hard/seeds/<handler>/). ``FIRMBOM_HARD_FULL=1`` sweeps every header word. The bomb and quine cases
build their input in process (nothing large is committed)."""

from __future__ import annotations

import gzip
import io
import lzma
import struct
import zipfile

import pytest
import test_hard_round4 as R4

from bench.fuzzall.driver import committed_seeds

# name -> (seed handler, seed index, scanned file name, [(start, length)] header regions swept word by word)
CASES = {
    "bcachefs": ("bcachefs", 0, "fs.img", [(4096, 256), (8192, 128)]),
    "zfs-vdev-set": ("zfs-vdev-set", 0, "pool.zfsset", [(0, 64), (40 + 16384, 256)]),
    "lvm-thin": ("lvm2-pv", 0, "pv.img", [(512, 128), (4096, 512)]),
    "lzham": ("lzham-lzh0", 0, "a.lzh", [(0, 32)]),
    "cbfs-payload": ("cbfs-payload", 0, "payload.bin", [(0, 64)]),
}
SWEEP = sorted(CASES)


def _data(case: str) -> bytes:
    h, i, _, _ = CASES[case]
    seeds = committed_seeds(h)
    if case == "lvm-thin":  # lvm2-pv has older seeds too: the thin head is the one added in round 8
        seeds = [s for s in seeds if len(s) == 1 << 20] or seeds
    if case == "lzham":
        seeds = sorted(seeds, key=len)[1:2]  # the 12 KB stream: a real model, not the 24-byte one
    return seeds[i] if i < len(seeds) else seeds[0]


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


def _nested(data: bytes, depth: int = 14) -> bytes:
    deep = data
    for i in range(depth):
        if i % 2:
            bio = io.BytesIO()
            with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("layer.bin", deep)
            deep = bio.getvalue()
        else:
            deep = gzip.compress(deep, 1, mtime=0)
    return deep


@pytest.mark.parametrize("case", SWEEP)
def test_repeated_and_nested_copies_are_bounded(tmp_path, case):
    """The image twice back to back (a quine-like duplicate), then under gzip and zip layers up to the depth limit."""
    data = _data(case)
    tree, secs = R4.run(tmp_path, data + data, CASES[case][2], "dup")
    R4.check(tree, secs, f"{case} duplicated", R4.TIME)
    tree, secs = R4.run(tmp_path, _nested(data), "nested.bin", "deep")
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


# cbfs-payload: the segment header (28 bytes per segment) lies inside the 48 bytes kept; a segment whose body is
# noise is still a segment (named by its header, bytes unverified).
HEADER_ONLY: set[str] = {"cbfs-payload"}


# ---- LZMA-alone header dictionary (found by bench.fuzzall in cbfs-payload, seed 1) ------------------------------------


def _alone(data: bytes, dict_size: int = 1 << 20) -> bytes:
    return lzma.compress(data, lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
                                                             "preset": 1}])


def test_lzma_alone_bounded_dictionary_gives_the_same_bytes():
    from firmbom.extract.codecs import lzmaalone

    data = b"".join(b"line %d of acme payload\n" % (i % 97) for i in range(4000))
    for dict_size in (1 << 16, 1 << 20, 1 << 26):
        blob = _alone(data, dict_size)
        assert lzmaalone.decompress(blob, len(data)) == data
    with pytest.raises(Exception) as ex:  # one byte over the limit is a typed output limit
        lzmaalone.decompress(blob, len(data) - 1)
    assert type(ex.value).__name__ == "OutputLimit"


class _Spy:
    """Stands in for lzma.LZMADecompressor and records the dictionary size of the header it is given (liblzma's own
    allocation is not visible to tracemalloc, so the test looks at what is asked for)."""

    real = lzma.LZMADecompressor
    sizes: list[int] = []

    def __init__(self, *a, **k):
        self.d = _Spy.real(*a, **k)

    def decompress(self, data, max_length=-1):
        _Spy.sizes.append(struct.unpack_from("<I", data, 1)[0])
        return self.d.decompress(data, max_length)


def test_lzma_alone_hostile_dictionary_does_not_reserve_it(monkeypatch):
    from firmbom.extract.codecs import lzmaalone

    data = b"acme" * 5000
    blob = bytearray(_alone(data))
    blob[1:5] = b"\xff\xff\xff\xff"  # a dictionary of almost 4 GiB
    _Spy.sizes = []
    monkeypatch.setattr(lzmaalone.lzma, "LZMADecompressor", _Spy)
    assert lzmaalone.decompress(bytes(blob), len(data)) == data
    assert _Spy.sizes == [20480]  # the output (20,000 bytes) rounded up to 4 KiB


def test_cbfs_payload_with_hostile_lzma_header_stays_small(tmp_path, monkeypatch):
    import test_real6_cbpayload as T

    from firmbom.extract.codecs import lzmaalone
    from firmbom.extract.handlers.real6_cbpayload import CbPayload

    code = b"\x90" * 40000
    blob = bytearray(_alone(code))
    blob[1:5] = b"\xff\xff\xff\xff"
    _Spy.sizes = []
    monkeypatch.setattr(lzmaalone.lzma, "LZMADecompressor", _Spy)
    assert CbPayload._decode(1, bytes(blob), len(code)) == code  # the decoder is asked for 40 KiB, not 4 GiB
    assert _Spy.sizes == [40960]
    # and through the whole reader (the engine may run it in a child process: the output is what is checked)
    img = T._payload([(b"CODE", 1, 0x1000000, bytes(blob), len(code))])
    tree, secs = R4.run(tmp_path, img, "payload.bin", "lz")
    R4.check(tree, secs, "cbfs-payload hostile lzma dictionary", R4.TIME)
    assert any(n.kind == "file" and n.size == len(code) for n in tree.nodes)