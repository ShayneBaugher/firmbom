"""Engine limits and hostile names (harden lane): bombs, deep nesting, many members, traversal and colliding names,
link loops, tiny inputs, and deterministic output. Every input is built at run time from invented content."""

from __future__ import annotations

import gzip
import io
import lzma
import tarfile
import time
import unicodedata
import zipfile
from pathlib import Path

import pytest

from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor


def scan(tmp: Path, data: bytes, name: str = "in.bin", limits: Limits | None = None, isolate: bool = False):
    src = tmp / "src"
    src.mkdir(parents=True, exist_ok=True)
    p = src / name
    p.write_bytes(data)
    ex = Extractor(tmp / "work", limits, isolate=isolate)
    tree = ex.scan(p)
    return tree, ex


def paths(tree) -> list[str]:
    return [n.path for n in tree.nodes]


def total_file_bytes(tree) -> int:
    return sum(n.size or 0 for n in tree.nodes if n.kind == "file" and n.parent is not None)


def tar_bytes(members: list[tuple[str, bytes | None, dict]]) -> bytes:
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w", format=tarfile.GNU_FORMAT) as t:
        for name, data, kw in members:
            ti = tarfile.TarInfo(name)
            for k, v in kw.items():
                setattr(ti, k, v)
            if data is not None:
                ti.size = len(data)
            t.addfile(ti, io.BytesIO(data) if data is not None else None)
    return bio.getvalue()


# ------------------------------------------------------------------------------------------------ bombs
SMALL = Limits(max_total_bytes=48 << 20, max_container_bytes=32 << 20, ratio_floor_bytes=8 << 20)


def test_zip_bomb_is_stopped_and_recorded(tmp_path):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for i in range(4):
            z.writestr(f"z{i}.bin", bytes(24 << 20))
    t0 = time.time()
    tree, _ = scan(tmp_path, bio.getvalue(), "bomb.zip", SMALL)
    assert time.time() - t0 < 60
    assert total_file_bytes(tree) <= 48 << 20
    assert tree.stats.limits_hit or any(n.meta.get("warnings") for n in tree.nodes)


@pytest.mark.parametrize("codec", ["gzip", "xz"])
def test_single_stream_bomb_stops_near_the_ratio_floor(tmp_path, codec):
    raw = bytes(80 << 20)
    blob = gzip.compress(raw, 9) if codec == "gzip" else lzma.compress(raw, preset=1)
    tree, _ = scan(tmp_path, blob, f"bomb.{codec}", SMALL)
    assert total_file_bytes(tree) <= 48 << 20
    assert tree.stats.limits_hit or any(n.meta.get("warnings") for n in tree.nodes)


def test_deeply_nested_zips_stop_at_the_depth_limit(tmp_path):
    blob = b"Acme leaf content\n" * 8
    for i in range(40):
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", zipfile.ZIP_STORED) as z:
            z.writestr(f"level{i}.dat" if i == 0 else f"level{i}.zip", blob)
        blob = bio.getvalue()
    tree, _ = scan(tmp_path, blob, "nest.zip", Limits(max_depth=8))
    depth = max(p.count("/") for p in paths(tree))
    assert depth <= 10
    assert tree.stats.limits_hit, "the depth limit must be recorded"


def test_zip_that_contains_itself_does_not_loop(tmp_path):
    """A zip whose member is a byte-identical copy of an earlier archive: the content cache ends the recursion."""
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("a.txt", b"Acme")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("one.zip", inner.getvalue())
        z.writestr("two.zip", inner.getvalue())
    t0 = time.time()
    tree, _ = scan(tmp_path, outer.getvalue(), "q.zip")
    assert time.time() - t0 < 30
    assert sum(1 for p in paths(tree) if p.endswith("a.txt")) == 2


def test_thousands_of_members_and_the_entry_limit(tmp_path):
    members = [(f"d{i % 50}/f{i}.txt", b"x%d" % i, {}) for i in range(1500)]
    tree, _ = scan(tmp_path, tar_bytes(members), "many.tar")
    assert sum(1 for n in tree.nodes if n.kind == "file") >= 1500
    tree, _ = scan(tmp_path / "lim", tar_bytes(members), "many.tar", Limits(max_entries_per_container=300))
    assert sum(1 for n in tree.nodes if n.kind == "file") < 400
    assert tree.stats.limits_hit or any(n.meta.get("warnings") for n in tree.nodes)


# ------------------------------------------------------------------------------------------------ names
HOSTILE = ["../../outside.txt", "/etc/passwd", "a/../../b.txt", "a\\..\\..\\c.txt", "C:\\Windows\\win.ini",
           "con", "NUL.txt", "aux/x", "trail. ", " lead", "tab\tname", "nul\x00byte", "x" * 3000, "dir/./f", "////"]


def test_hostile_names_stay_inside_and_are_normalised(tmp_path):
    members = [(n, b"Acme " + n.encode("utf-8", "replace")[:20], {}) for n in HOSTILE]
    tree, ex = scan(tmp_path, tar_bytes(members), "h.tar")
    for n in tree.nodes:
        rel = (n.rel or "").lstrip("/")
        assert ".." not in rel.split("/") and "\x00" not in n.path and "\\" not in rel, n.path
    # nothing was written outside the work directory
    outside = [p for p in (tmp_path).rglob("*") if tmp_path / "work" not in p.parents and tmp_path / "src" not in p.parents
               and p != tmp_path / "work" and p != tmp_path / "src"]
    assert not outside, outside


def test_names_that_collide_are_all_kept_and_distinct(tmp_path):
    nfc = unicodedata.normalize("NFC", "caf\u00e9.txt")
    nfd = unicodedata.normalize("NFD", "caf\u00e9.txt")
    names = ["A.txt", "a.txt", "dup.txt", "dup.txt", "dup.txt", nfc, nfd, "x/y", "x/y/", "X/Y"]
    members = [(n, b"body-%d" % i, {}) for i, n in enumerate(names)]
    tree, _ = scan(tmp_path, tar_bytes(members), "c.tar")
    files = [n for n in tree.nodes if n.kind == "file" and n.parent is not None]
    assert len({n.path for n in files}) == len(files) == len(names)
    bodies = sorted(Path(tree.blob_path(n)).read_bytes() for n in files)
    assert bodies == sorted(b"body-%d" % i for i in range(len(names)))  # no member overwrote another


# ------------------------------------------------------------------------------------------------ links
def test_symlink_loops_and_hardlink_chains_are_not_followed(tmp_path):
    members = [
        ("a", None, {"type": tarfile.SYMTYPE, "linkname": "b"}),
        ("b", None, {"type": tarfile.SYMTYPE, "linkname": "a"}),
        ("self", None, {"type": tarfile.SYMTYPE, "linkname": "self"}),
        ("up", None, {"type": tarfile.SYMTYPE, "linkname": "../../../etc"}),
        ("abs", None, {"type": tarfile.SYMTYPE, "linkname": "/etc/shadow"}),
        ("real.txt", b"Acme real", {}),
        ("h1", None, {"type": tarfile.LNKTYPE, "linkname": "real.txt"}),
        ("h2", None, {"type": tarfile.LNKTYPE, "linkname": "h1"}),
        ("h3", None, {"type": tarfile.LNKTYPE, "linkname": "h3"}),
        ("h4", None, {"type": tarfile.LNKTYPE, "linkname": "missing"}),
        ("d/", None, {"type": tarfile.DIRTYPE}),
        ("d/loop", None, {"type": tarfile.SYMTYPE, "linkname": ".."}),
    ]
    t0 = time.time()
    tree, _ = scan(tmp_path, tar_bytes(members), "l.tar")
    assert time.time() - t0 < 30
    kinds = {n.path.rsplit("/", 1)[-1]: n.kind for n in tree.nodes}
    assert kinds["a"] == "symlink" and kinds["real.txt"] == "file"


# ------------------------------------------------------------------------------------------------ tiny and repeat
@pytest.mark.parametrize("data", [b"", b"\x00", b"\x1f", b"P", b"\xff" * 1, b"PK", b"\x1f\x8b", b"BZh", b"7z\xbc\xaf\x27\x1c",
                                  b"\xfd7zXZ\x00"])
def test_tiny_inputs_never_raise(tmp_path, data):
    tree, _ = scan(tmp_path, data, "t.bin")
    assert tree.nodes[0].kind == "file"


def test_output_is_deterministic(tmp_path):
    members = [(f"d{i % 7}/f{i}.txt", b"body %d" % (i % 13), {}) for i in range(300)]
    members += [("a", None, {"type": tarfile.SYMTYPE, "linkname": "b"}), ("A", b"x", {}), ("a2", b"x", {})]
    blob = tar_bytes(members)
    t1, _ = scan(tmp_path / "one", blob, "d.tar")
    t2, _ = scan(tmp_path / "two", blob, "d.tar")
    assert [(n.path, n.kind, n.size, n.sha256, n.link_target) for n in t1.nodes] == \
           [(n.path, n.kind, n.size, n.sha256, n.link_target) for n in t2.nodes]


def test_uniform_data_costs_no_transform_passes(tmp_path, monkeypatch):
    """A zero-filled (or erased) file: every XOR key derived from a magic "decodes" it, so the transform search used
    to write a full-size copy per candidate before rejecting it."""
    from firmbom.extract.salvage import transform as tf
    calls = []
    real = tf.write
    monkeypatch.setattr(tf, "write", lambda *a, **k: (calls.append(1), real(*a, **k))[1])
    for fill in (b"\x00", b"\xff"):
        scan(tmp_path / fill.hex(), fill * (2 << 20), "blank.bin")
    assert not calls

def test_a_handler_result_with_no_members_is_never_silent(tmp_path, monkeypatch):
    """A container handler that lists nothing and says nothing (a cut archive read as empty) gets a warning."""
    from firmbom.extract.handlers import archives
    monkeypatch.setattr(archives.Cpio, "extract", lambda self, src, offset, length, ctx, m: None)
    monkeypatch.setattr(archives.Cpio, "is_filesystem", False)  # (a file system is reported as unread instead)
    hdr = b"070701" + b"".join(b"%08X" % v for v in (1, 0o100644, 0, 0, 1, 0, 5, 0, 0, 0, 0, 10, 0))
    blob = hdr + b"hello.txt\x00" + b"hello\x00\x00\x00"
    tree, _ = scan(tmp_path, blob + bytes(1024), "x.cpio")
    root = tree.nodes[0]
    assert root.fmt == "cpio"
    assert any("no members" in w for w in root.meta.get("warnings", [])), root.meta


@pytest.mark.parametrize("name", ["gnu-sparse.tar", "pax-sparse.tar"])
def test_huge_sparse_tar_member_is_cut_by_the_ratio_budget(tmp_path, name):
    """A 200 GiB GNU/PAX sparse member in a 10-20 KB tar (made with GNU tar 1.35 --sparse): the budget, not the disk,
    ends it, and the cut is recorded."""
    data = (Path(__file__).parent / "fixtures" / "hard" / name).read_bytes()
    t0 = time.time()
    tree, _ = scan(tmp_path, data, name, Limits(ratio_floor_bytes=8 << 20))
    assert time.time() - t0 < 120
    assert total_file_bytes(tree) <= 128 << 20
    assert tree.stats.limits_hit or any(n.meta.get("warnings") for n in tree.nodes)

def test_header_less_stream_guess_is_capped_by_a_small_ratio(tmp_path, monkeypatch):
    """A 6 MB file of 0x55 bytes behind a 14-byte start "decodes" as raw deflate into gigabytes of garbage (two minutes); the speculative
    decode is capped at max(64 MiB, 50 x its input)."""
    from firmbom.extract.salvage import steps, streams
    caps = []

    def fake(path, offset, dst, cap, deadline):
        caps.append(cap)
        return None

    monkeypatch.setattr(streams, "decode_deflate", fake)
    blob = bytes.fromhex("ecc101010000008090feafee080a") + bytes(8190) + bytes([0x55]) * (3 << 20)
    scan(tmp_path, blob, "fill.bin")
    assert caps, "the guess was never tried: the test no longer exercises the cap"
    assert max(caps) <= max(steps.SPECULATIVE_FLOOR, steps.SPECULATIVE_RATIO * len(blob))

def test_yaffs2_header_size_claim_is_charged_before_the_hole_is_filled(tmp_path):
    """A fuzz finding (6 KB image): an object header claiming a huge size made the handler write the whole hole."""
    data = (Path(__file__).parent / "fixtures" / "hard" / "yaffs2-huge-size.bin").read_bytes()
    t0 = time.time()
    tree, _ = scan(tmp_path, data, "y.img")
    assert time.time() - t0 < 30
    assert tree.stats.limits_hit or any(n.meta.get("warnings") for n in tree.nodes)
    assert total_file_bytes(tree) <= 128 << 20

def _v7_tar(members):
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in members:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    raw = bytearray(bio.getvalue())
    for pos in range(0, len(raw) - 1024, 512):
        if raw[pos + 257:pos + 262] == b"ustar":
            raw[pos + 257:pos + 265] = bytes(8)  # no magic, no version: a v7 header
            raw[pos + 148:pos + 156] = b"        "
            raw[pos + 148:pos + 156] = b"%06o\x00 " % sum(raw[pos:pos + 512])
    return bytes(raw)


def test_v7_tar_without_the_ustar_magic_is_read(tmp_path):
    tree, _ = scan(tmp_path, _v7_tar([("fruits/cherry1.txt", b"cherry 1"), ("b.txt", b"bb")]), "v7.tar")
    assert tree.nodes[0].fmt == "tar"
    names = {n.path.split("/", 1)[1] for n in tree.nodes[1:]}
    assert {"fruits/cherry1.txt", "b.txt"} <= names


@pytest.mark.parametrize("blob", [b"Acme plain text\n" * 100, bytes(range(256)) * 8, b"0" * 600, b" " * 600])
def test_text_and_noise_are_not_mistaken_for_v7_tar(tmp_path, blob):
    tree, _ = scan(tmp_path, blob, "x.bin")
    assert tree.nodes[0].fmt != "tar"

@pytest.mark.parametrize("name,version", [("minix-v1-be", 1), ("minix-v3-be", 3)])
def test_minix_big_endian_volumes_are_read(tmp_path, name, version):
    """Volumes made on a big-endian host (two images from the MIT-licensed unblob test set, see the fixtures README)."""
    data = lzma.decompress((Path(__file__).parent / "fixtures" / "hard" / f"{name}.img.xz").read_bytes())
    tree, _ = scan(tmp_path, data, "v.img")
    root = tree.nodes[0]
    assert root.fmt == "minix" and not root.meta.get("unextracted"), root.meta
    got = {n.path.split("/", 1)[1]: n.size for n in tree.nodes[1:] if n.kind == "file"}
    assert got == {"apple.txt": 6, "fruit/banana.txt": 7, "fruit/cherry.txt": 7}

@pytest.mark.parametrize("name,files", [
    ("ufs2-min", {"foo.txt": 10, "fruits/apple/apple1": 17, "fruits/orange/orange1": 17}),
    ("solaris-ufs1-min", {"foo.txt": 10, "fruits/apple/apple1": 17, "fruits/orange/orange1": 18}),
])
def test_ufs_directory_records_of_ufs2_and_solaris_are_read(tmp_path, name, files):
    """UFS2 always has the new record (type, u8 namlen) whatever its inode-format field says, and Solaris UFS1 keeps
    other data in that field and has the old record (u16 namlen); both read from 2 MiB images in the unblob test set."""
    data = lzma.decompress((Path(__file__).parent / "fixtures" / "hard" / f"{name}.img.xz").read_bytes())
    tree, _ = scan(tmp_path, data, "v.img")
    assert tree.nodes[0].fmt == "ufs" and not tree.nodes[0].meta.get("unextracted"), tree.nodes[0].meta
    got = {n.path.split("/", 1)[1]: n.size for n in tree.nodes[1:] if n.kind == "file"}
    assert {k: v for k, v in got.items() if k in files} == files

@pytest.mark.parametrize("name", ["2048.16.le", "16384.64.ecc.be", "8192.512.le"])
def test_yaffs2_nand_geometries_beyond_2048_64_are_read(tmp_path, name):
    """Page and spare sizes of vendor NAND dumps (spare 16 with 14 tag bytes, 16 KiB pages, 512-byte spares), from the
    unblob test set (MIT, filesystem/yaffs/__input__/sample.<page>.<spare>[.ecc].<endian>.yaffs2)."""
    raw = lzma.decompress((Path(__file__).parent / "fixtures" / "hard" / f"yaffs2-{name}.yaffs2.xz").read_bytes())
    tree, _ = scan(tmp_path, raw, "n.yaffs2")
    assert tree.nodes[0].fmt == "yaffs2" and not tree.nodes[0].meta.get("unextracted"), tree.nodes[0].meta
    got = {n.path.split("/", 1)[1]: n.size for n in tree.nodes[1:] if n.kind == "file"}
    assert got == {"fruits/apple.txt": 6, "fruits/banana.txt": 7, "fruits/cherry.txt": 7, "fruits/tomato.txt": 7,
                   "vegetables/kale.txt": 5, "vegetables/potato.txt": 7}

def test_zip_member_with_another_name_in_its_local_header_is_still_read(tmp_path):
    """python's zipfile refuses a member whose local header names another file than the central directory; the
    archive is still readable (7-zip and unblob read it): content kept, central name used, the difference reported."""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        z.writestr("blue.txt", b"blue\n")
        z.writestr("red.txt", b"red\n")
    raw = bytearray(bio.getvalue())
    at = raw.index(b"blue.txt")  # the local header's copy comes first
    raw[at:at + 8] = b"navy.txt"
    tree, _ = scan(tmp_path, bytes(raw), "renamed.zip")
    root = tree.nodes[0]
    assert root.fmt == "zip"
    got = {n.path.split("/", 1)[1]: n.size for n in tree.nodes[1:] if n.kind != "dir"}
    assert got == {"blue.txt": 5, "red.txt": 4}, got
    assert any("local header" in w for w in root.meta.get("warnings", [])), root.meta