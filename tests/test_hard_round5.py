"""Hostile-input limits for the round 4 readers (harden lane, round 5): JFS, NILFS2, WIM with LZMS, UEFI terse
executables, UEFI variable stores, Android COW and imgdiff patches.

Same promises and helpers as ``test_hard_round4.py``: header words replaced by absurd lengths, cuts at header
boundaries, the image repeated and buried under compression layers, noise behind the first bytes. Every case starts
from a committed fixture (tests/fixtures/{fs4,real4}/README.md) or an in-memory image built by the format's own test.
``FIRMBOM_HARD_FULL=1`` sweeps every header word."""

from __future__ import annotations

import gzip
import io
import struct
from pathlib import Path

import pytest
import test_cod4_cow as COW
import test_cod4_imgdiff as IMGD
import test_hard_round4 as R4

from firmbom.extract.base import Limits  # noqa: F401  (Limits is what R4.LIM is)

FIXT = Path(__file__).parent / "fixtures"
TIME = 90.0  # each scan starts a worker process; with several lanes scanning, 76 s was seen for a 2 MiB file
GZ = R4._gz
RAW = R4._raw

# name -> (loader, [(start, length)] header regions swept word by word)
CASES = {
    "jfs": (lambda: GZ("fs4/jfs_mini.img.gz"), [(0x8000, 160)]),
    "nilfs2": (lambda: GZ("fs4/nilfs2_mini.img.gz"), [(1024, 192)]),
    "wim-lzms": (lambda: RAW("fs4/wim_lzms.wim"), [(0, 208)]),
    "uefi-te": (lambda: RAW("real4/pei-small.te"), [(0, 64)]),
    "uefi-varstore": (lambda: GZ("real4/OVMF_VARS_4M.ms.fd.gz"), [(0, 160)]),
    "cow-v3": (lambda: COW.v3([2, 2, 1, 3, 6, 4], buf=0x2000), [(0, 120)]),
    "cow-v2": (lambda: COW.v2(7), [(0, 64)]),
    "imgdiff": (lambda: IMGD.build([("normal", 0, 1000), ("raw", b"literal bytes"), ("deflate", 2000, 500)]),
                [(0, 140)]),
}
NAMES = {"jfs": "j.img", "nilfs2": "n.img", "wim-lzms": "x.wim", "uefi-te": "m.te", "uefi-varstore": "vars.fd",
         "cow-v3": "system.cow", "cow-v2": "old.cow", "imgdiff": "boot.imgdiff"}
SWEEP = sorted(CASES)


@pytest.mark.parametrize("case", SWEEP)
def test_header_words_set_to_absurd_values_never_crash_or_balloon(tmp_path, case):
    loader, spec = CASES[case]
    data = loader()
    muts = [(at, v) for s, n in R4.regions(data, spec) for at in range(s - s % 4, s + n - 3, 4)
            for v in ((0xFFFFFFFF, 0x7FFFFFFF, 0x80000000) if R4.FULL else (0xFFFFFFFF if (at // 4) % 2 else 0x7FFFFFFF,))]
    done = 0
    for at, v in R4._sample(muts, len(data)):
        bad = data[:at] + struct.pack("<I", v) + data[at + 4:]
        tree, secs = R4.run(tmp_path, bad, NAMES[case], f"w{done % 2}")
        R4.check(tree, secs, f"{case} word@{at}={v:#x}", TIME)
        done += 1
    assert done


@pytest.mark.parametrize("case", SWEEP)
def test_cut_at_header_boundaries_is_typed_and_bounded(tmp_path, case):
    loader, spec = CASES[case]
    data = loader()
    cuts = sorted({c for s, n in R4.regions(data, spec) for c in range(s, s + n + 1, 16) if 0 < c < len(data)} |
                  {len(data) - 1, len(data) // 2})
    for i, c in enumerate(R4._sample(cuts, len(data))):
        tree, secs = R4.run(tmp_path, data[:c], NAMES[case], f"c{i % 2}")
        R4.check(tree, secs, f"{case} cut@{c}", TIME)


@pytest.mark.parametrize("case", SWEEP)
def test_repeated_and_nested_copies_are_bounded(tmp_path, case):
    """The image twice back to back (a quine-like duplicate), then under gzip and zip layers up to the depth limit."""
    import zipfile
    data = CASES[case][0]()
    tree, secs = R4.run(tmp_path, data + data, NAMES[case], "dup")
    R4.check(tree, secs, f"{case} duplicated", TIME)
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
    data = CASES[case][0]()
    noise = bytearray()
    x = 54321
    for _ in range(64 << 10):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        noise.append((x >> 16) & 0xFF)
    tree, secs = R4.run(tmp_path, data[:48] + bytes(noise), NAMES[case], "noise")
    R4.check(tree, secs, f"{case} noise", TIME)
    # a header-only format (COW v2) is named from its header alone; nothing may be unpacked out of noise
    members = [n for n in tree.nodes if n.parent is not None and n.kind == "file"]
    assert not members, f"{case}: noise behind the first 48 bytes yielded {[n.path for n in members][:3]}"


# ---------------------------------------------------- sparse sets and Qualcomm packages (sibling-file hook)
def _set_dir(tmp: Path, leaf: str, files: dict[str, bytes]) -> Path:
    d = tmp / leaf
    d.mkdir(parents=True, exist_ok=True)
    for k, v in files.items():
        (d / k).write_bytes(v)
    return d


def _scan_dir_target(d: Path, target: str):
    import time

    from firmbom.extract.engine import Extractor
    t0 = time.time()
    tree = Extractor(d / "work", R4.LIM).scan(d / target)
    return tree, time.time() - t0


def test_sparse_set_parts_with_absurd_header_words_are_bounded(tmp_path):
    import test_eng4_sparseset as SS
    parts = SS.PARTS
    done = 0
    # words of the 28-byte file header and of the first chunk header of the middle part: counts, sizes, block sizes
    for at in range(8, 28 + 12, 4):
        for v in (0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0):
            bad = bytearray(parts[1])
            struct.pack_into("<I", bad, at, v)
            d = _set_dir(tmp_path, f"s{done}", {"s_sparsechunk.0": parts[0], "s_sparsechunk.1": bytes(bad),
                                                "s_sparsechunk.2": parts[2]})
            tree, secs = _scan_dir_target(d, "s_sparsechunk.0")
            R4.check(tree, secs, f"sparse set word@{at}={v:#x}", TIME)
            done += 1
    assert done


def test_sparse_set_cut_parts_and_duplicated_parts_are_bounded(tmp_path):
    import test_eng4_sparseset as SS
    parts = SS.PARTS
    cases = {"cut28": [parts[0], parts[1][:28], parts[2]], "cut40": [parts[0], parts[1][:40], parts[2]],
             "same": [parts[0]] * 3, "empty": [parts[0], b"", parts[2]], "many": [parts[0]] * 40}
    for leaf, ps in cases.items():
        d = _set_dir(tmp_path, leaf, {f"s_sparsechunk.{i}": p for i, p in enumerate(ps)})
        tree, secs = _scan_dir_target(d, "s_sparsechunk.0")
        R4.check(tree, secs, f"sparse set {leaf}", TIME)


def _prog(**kw) -> str:
    a = {"SECTOR_SIZE_IN_BYTES": "512", "filename": "x.img", "label": "x", "num_partition_sectors": "8",
         "physical_partition_number": "0", "sparse": "false", "start_sector": "0"}
    a.update(kw)
    return "<program " + " ".join(f'{k}="{v}"' for k, v in a.items()) + "/>"


RAWPROGRAM_HOSTILE = {
    "huge-counts": [_prog(num_partition_sectors="18446744073709551615", start_sector="18446744073709551615"),
                    _prog(SECTOR_SIZE_IN_BYTES="4294967295", num_partition_sectors="4294967295")],
    "zero-and-negative": [_prog(SECTOR_SIZE_IN_BYTES="0"), _prog(num_partition_sectors="-5", start_sector="-1"),
                          _prog(SECTOR_SIZE_IN_BYTES="abc", num_partition_sectors="1e999")],
    "names": [_prog(filename=n) for n in ("../../esc.bin", "/abs/x.img", "C:\\win\\x.img", "a/../../b.img",
                                           "x.img", "X.IMG", "x.img\x00", "con", "nul.img", "." * 300)],
    "many": [_prog(filename=f"x{i % 50}.img", start_sector=str(i)) for i in range(20000)],
}


@pytest.mark.parametrize("case", sorted(RAWPROGRAM_HOSTILE))
def test_rawprogram_hostile_programs_are_bounded(tmp_path, case):
    xml = "<?xml version=\"1.0\" ?>\n<data>\n" + "\n".join(RAWPROGRAM_HOSTILE[case]) + "\n</data>\n"
    d = _set_dir(tmp_path, case, {"rawprogram0.xml": xml.encode("utf-8", "replace"), "x.img": b"X" * 4096,
                                  "x0.img": b"Y" * 4096})
    (tmp_path / "esc.bin").write_bytes(b"must not be read")
    tree, secs = _scan_dir_target(d, "rawprogram0.xml")
    R4.check(tree, secs, f"rawprogram {case}", TIME)
    assert not any(Path(n.path).name == "esc.bin" for n in tree.nodes)  # nothing outside the package directory


def test_rawprogram_entity_bomb_and_deep_nesting_are_bounded(tmp_path):
    bomb = ('<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "' + "A" * 1000 + '">' +
            "".join(f'<!ENTITY e{i} "&e{i - 1};&e{i - 1};&e{i - 1};&e{i - 1};">' if i else '<!ENTITY e0 "&a;">'
                    for i in range(8)) + ']><data><program filename="&e7;" SECTOR_SIZE_IN_BYTES="512" '
            'num_partition_sectors="1" start_sector="0"/></data>')
    deep = "<data>" * 5000 + "</data>" * 5000
    for leaf, xml in (("bomb", bomb), ("deep", deep), ("dtd-ext", '<!DOCTYPE d SYSTEM "file:///C:/Windows/win.ini"><data/>')):
        d = _set_dir(tmp_path, leaf, {"rawprogram0.xml": xml.encode()})
        tree, secs = _scan_dir_target(d, "rawprogram0.xml")
        R4.check(tree, secs, f"rawprogram {leaf}", TIME)


def test_qcom_flash_xml_cut_short_is_warned_not_silent(tmp_path):
    """Found by the partial oracle: a flash XML cut mid-element listed the programs before the cut and said nothing."""
    xml = (FIXT / "soc" / "qcom" / "rawprogram0_demo.xml").read_bytes()
    whole, _ = R4.run(tmp_path, xml, "rawprogram0.xml", "whole")
    assert not any("</data>" in w for w in whole.nodes[0].meta.get("warnings") or [])
    cut, _ = R4.run(tmp_path, xml[:xml.index(b"<program", 500) + 20], "rawprogram0.xml", "cut")
    assert any("</data>" in w for w in cut.nodes[0].meta.get("warnings") or [])


def _ar(members: list[tuple[str, bytes]]) -> bytes:
    out = b"!<arch>\n"
    for name, body in members:
        out += (f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(body):<10}").encode() + b"`\n" + body
        out += b"\n" if len(body) & 1 else b""
    return out


def test_ar_magic_with_a_bad_first_header_still_carves_a_valid_archive_behind_it(tmp_path):
    """Found by the unblob differential: the leaf name 'ar' stopped the carve, so a valid archive behind 268 bytes of
    garbage that start with the ar magic was never looked at."""
    good = _ar([("one.txt", b"first body\n"), ("two.txt", b"second\n")])
    junk = bytes((i * 37 + 11) & 0xFF for i in range(260))
    tree, secs = R4.run(tmp_path, b"!<arch>\n" + junk + good, "mixed.ar")
    R4.check(tree, secs, "ar behind a bad header", TIME)
    names = sorted(n.path.rsplit("/", 1)[-1] for n in tree.nodes if n.kind == "file" and n.parent is not None)
    assert "one.txt" in names and "two.txt" in names
