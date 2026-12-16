"""Hostile-input limits for the round 2-3 readers (harden lane, round 4): APK signing blocks, FIT images, DLT, MDF3 and
MDF4, f2fs compression, btrfs send streams, ext journal replay, ChromeOS kernel partitions and Mender artifacts.

Every case starts from a committed fixture (tests/fixtures/{and3,auto3,fs3}/README.md say how each was built) and
checks the same promises: no crash, bounded time, bounded output, no member path that leaves the tree, nothing
doubled when the image is repeated or nested. Header words are replaced by absurd lengths (a sweep over the words of
each format's header), the image is repeated (a quine-like duplicate), buried under compression layers, and cut at
every header boundary."""

from __future__ import annotations

import gzip
import io
import lzma
import os
import re
import struct
import tarfile
import time
import warnings
import zipfile
from pathlib import Path

import pytest

from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor

FIXT = Path(__file__).parent / "fixtures"
LIM = Limits(max_total_bytes=96 << 20, max_container_bytes=64 << 20, ratio_floor_bytes=8 << 20,
             container_timeout_s=20)
CRASH = re.compile(r"\b(IndexError|KeyError|TypeError|AttributeError|OverflowError|MemoryError|RecursionError|"
                   r"UnboundLocalError|ZeroDivisionError|struct\.error|UnicodeDecodeError|AssertionError|"
                   r"OSError|BufferError)\b")


def _xz(p: str) -> bytes:
    return lzma.decompress((FIXT / p).read_bytes())


def _gz(p: str) -> bytes:
    return gzip.decompress((FIXT / p).read_bytes())


def _raw(p: str) -> bytes:
    return (FIXT / p).read_bytes()


# name -> (loader, [(start, length)] header regions swept word by word; a negative start counts from the end)
CASES = {
    "apk-signing": (lambda: _raw("and3/acme_rsa_v2v3.apk"), [(0, 32), (-96, 96)]),
    "fit": (lambda: _raw("auto3/plain.itb"), [(0, 96)]),
    "fit-external": (lambda: _raw("auto3/external.itb"), [(0, 96)]),
    "dlt": (lambda: _raw("auto3/acme.dlt"), [(0, 96)]),
    "mdf3": (lambda: _raw("auto3/chan3.mdf"), [(0, 128)]),
    "mdf4": (lambda: _raw("auto3/chan.mf4"), [(0, 192)]),
    "f2fs-compress": (lambda: _gz("and3/acme_f2fs_compress_lz4.img.gz"), [(1024, 128)]),
    "btrfs-send": (lambda: _xz("fs3/bsend_incr.send.xz"), [(0, 96)]),
    "ext-journal": (lambda: _xz("fs3/ext_jrn.img.xz"), [(1024, 128)]),
    "chromeos": (lambda: _raw("and3/acme_cros_kernel_x86.bin"), [(0, 128)]),
    "mender": (lambda: _raw("and3/acme_gzip.mender"), [(0, 16)]),
}
NAMES = {"apk-signing": "app.apk", "fit": "x.itb", "fit-external": "x.itb", "dlt": "x.dlt", "mdf3": "x.mdf",
         "mdf4": "x.mf4", "f2fs-compress": "f.img", "btrfs-send": "x.send", "ext-journal": "x.img",
         "chromeos": "kern.bin", "mender": "x.mender"}


def run(tmp: Path, data: bytes, name: str, leaf: str = "a"):
    d = tmp / leaf
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    p.write_bytes(data)
    t0 = time.time()
    tree = Extractor(d / "work", LIM).scan(p)
    return tree, time.time() - t0


def check(tree, secs: float, what: str, limit: float = 30.0) -> None:
    assert secs < limit, f"{what}: {secs:.1f} s"
    errs = [e for e in tree.stats.errors if CRASH.search(str(e.get("error", "")))]
    assert not errs, f"{what}: {errs[:2]}"
    for n in tree.nodes:
        for w in n.meta.get("warnings") or []:
            assert not CRASH.search(str(w)), f"{what}: {n.path}: {w}"
        parts = n.path.replace("\\", "/").split("/")
        assert ".." not in parts, f"{what}: {n.path}"
        assert not n.path.startswith(("/", "\\")) and not re.match(r"^[A-Za-z]:", n.path), f"{what}: {n.path}"
    total = sum(n.size or 0 for n in tree.nodes if n.kind == "file" and n.parent is not None)
    assert total <= 96 << 20, f"{what}: {total} bytes"


def regions(data: bytes, spec):
    for start, length in spec:
        s = start if start >= 0 else max(len(data) + start, 0)
        yield s, min(length, len(data) - s)


FULL = os.environ.get("FIRMBOM_HARD_FULL") == "1"  # every header word and every cut; the default samples them
TIME = 40.0  # generous: the sweep shares the machine; the bombs it guards against run for minutes
# the two 16 and 128 MiB images cost half a minute per scan: their header sweeps run with FIRMBOM_HARD_FULL=1 (their
# own absurd-length cases are in test_and3_f2fs.py and test_fs3_ext.py); every other test here covers them
SWEEP = [c for c in sorted(CASES) if FULL or c not in ("f2fs-compress", "ext-journal")]
BIG_COMPRESSED = {"f2fs-compress": lambda: _raw("and3/acme_f2fs_compress_lz4.img.gz"),
                  "ext-journal": lambda: _raw("fs3/ext_jrn.img.xz")}


def _sample(items: list, size: int) -> list:
    """All of ``items`` for a full run; else at most 12 (3 for images over 4 MiB), evenly spread, always the ends."""
    cap = 3 if size > (4 << 20) else 12
    if FULL or len(items) <= cap:
        return items
    step = (len(items) - 1) / (cap - 1)
    return [items[round(i * step)] for i in range(cap)]


@pytest.mark.parametrize("case", SWEEP)
def test_header_words_set_to_absurd_values_never_crash_or_balloon(tmp_path, case):
    loader, spec = CASES[case]
    data = loader()
    muts = [(at, v) for s, n in regions(data, spec) for at in range(s - s % 4, s + n - 3, 4)
            for v in ((0xFFFFFFFF, 0x7FFFFFFF, 0x80000000) if FULL else (0xFFFFFFFF if (at // 4) % 2 else 0x7FFFFFFF,))]
    done = 0
    for at, v in _sample(muts, len(data)):
        bad = data[:at] + struct.pack("<I", v) + data[at + 4:]
        tree, secs = run(tmp_path, bad, NAMES[case], f"w{done % 2}")
        check(tree, secs, f"{case} word@{at}={v:#x}", TIME)
        done += 1
    assert done


@pytest.mark.parametrize("case", SWEEP)
def test_cut_at_header_boundaries_is_typed_and_bounded(tmp_path, case):
    loader, spec = CASES[case]
    data = loader()
    cuts = sorted({c for s, n in regions(data, spec) for c in range(s, s + n + 1, 16) if 0 < c < len(data)} |
                  {len(data) - 1, len(data) // 2})
    for i, c in enumerate(_sample(cuts, len(data))):
        tree, secs = run(tmp_path, data[:c], NAMES[case], f"c{i % 2}")
        check(tree, secs, f"{case} cut@{c}", TIME)


def _small(case: str) -> tuple[bytes, str]:
    """The image itself, or for the two large ones their compressed fixture (a repeated 128 MiB file proves nothing)."""
    if case in BIG_COMPRESSED:
        return BIG_COMPRESSED[case](), "x.bin"
    return CASES[case][0](), NAMES[case]


@pytest.mark.parametrize("case", sorted(CASES))
def test_repeated_and_nested_copies_are_bounded(tmp_path, case):
    """The image twice back to back (a quine-like duplicate), then buried under gzip and zip layers up to the depth
    limit: the scan ends, stays inside the byte budget and records what it cut."""
    data, name = _small(case)
    tree, secs = run(tmp_path, data + data, name, "dup")
    check(tree, secs, f"{case} duplicated", TIME)
    deep = data
    for i in range(14):
        if i % 2:
            bio = io.BytesIO()
            with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("layer.bin", deep)
            deep = bio.getvalue()
        else:
            deep = gzip.compress(deep, 1, mtime=0)
    tree, secs = run(tmp_path, deep, "nested.bin", "deep")
    check(tree, secs, f"{case} nested", 90.0)


@pytest.mark.parametrize("case", sorted(CASES))
def test_random_noise_with_the_first_bytes_of_the_image_is_not_a_format(tmp_path, case):
    data, name = _small(case)
    noise = bytearray()
    x = 12345
    for _ in range(64 << 10):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        noise.append((x >> 16) & 0xFF)
    tree, secs = run(tmp_path, data[:48] + bytes(noise), name, "noise")
    check(tree, secs, f"{case} noise", TIME)


# ---------------------------------------------------------------- name collision and traversal inside carried tars
def _tar(members: list[tuple[str, bytes]]) -> bytes:
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w", format=tarfile.GNU_FORMAT) as t:
        for name, body in members:
            ti = tarfile.TarInfo(name)
            ti.size = len(body)
            t.addfile(ti, io.BytesIO(body))
    return bio.getvalue()


def test_mender_artifact_with_hostile_and_colliding_member_names(tmp_path):
    inner = _tar([("../../escape.txt", b"one"), ("/abs/path.txt", b"two"), ("C:\\win\\x.txt", b"three"),
                  ("dup.txt", b"first"), ("dup.txt", b"second"), ("DUP.txt", b"third")])
    outer = _tar([("version", b'{"format": "mender", "version": 3}\n'), ("manifest", b""),
                  ("header.tar.gz", gzip.compress(_tar([("header-info", b"{}")]), 1, mtime=0)),
                  ("data/0000.tar.gz", gzip.compress(inner, 1, mtime=0)), ("../../outside.bin", b"x")])
    tree, secs = run(tmp_path, outer, "u.mender")
    check(tree, secs, "mender hostile names")
    paths = [n.path for n in tree.nodes]
    assert len(paths) == len(set(paths))


def test_apk_with_hostile_and_colliding_entry_names_after_a_signing_block(tmp_path):
    apk = _raw("and3/acme_rsa_v2v3.apk")
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_STORED) as z:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # zipfile warns about the duplicate names this test wants
            for name in ("../../x.dex", "/abs/classes.dex", "a/../../b", "dup", "dup", "DUP"):
                z.writestr(zipfile.ZipInfo(name), b"payload " + name.encode())
    # the signing block of the fixture glued before this zip's central directory is not valid for it: the zip must
    # still read as an ordinary zip, and nothing may leave the tree
    tree, secs = run(tmp_path, bio.getvalue() + apk[-200:], "h.apk")
    check(tree, secs, "apk hostile names")
    paths = [n.path for n in tree.nodes]
    assert len(paths) == len(set(paths))


def test_btrfs_send_with_traversing_and_colliding_paths(tmp_path):
    def cmd(op: int, attrs: list[tuple[int, bytes]]) -> bytes:
        body = b"".join(struct.pack("<HH", t, len(v)) + v for t, v in attrs)
        return struct.pack("<IHI", len(body), op, 0) + body

    head = b"btrfs-stream\x00" + struct.pack("<I", 1)
    def path(p: str) -> tuple[int, bytes]:
        return 15, p.encode()  # A_PATH

    cmds = [cmd(1, [(15, b"snap"), (1, b"\x00" * 16), (2, struct.pack("<Q", 1))])]
    for name in ("../../esc", "/abs", "dup", "dup", "DUP", "a/../../b"):
        cmds.append(cmd(3, [path(name)]))  # MKFILE
        cmds.append(cmd(15, [path(name), (18, struct.pack("<Q", 0)), (19, b"data")]))  # WRITE
    tree, secs = run(tmp_path, head + b"".join(cmds), "t.send")
    check(tree, secs, "btrfs send hostile names")
    paths = [n.path for n in tree.nodes]
    assert len(paths) == len(set(paths))
