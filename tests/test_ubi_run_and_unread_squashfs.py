"""UBI erase-block runs (one image, not one image per block), squashfs superblocks the reader refuses (reported with
their reason), and a firmware-level blob that nothing explains (reported as unknown data, never silently complete).
Inputs are invented and built in the test; nothing comes from the corpus or the network."""

from __future__ import annotations

import hashlib
import io
import struct
import zipfile
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.entropy import byte_entropy, window_summary
from firmbom.extract.handlers.fs_b import Ubi
from firmbom.extract.handlers.squashfs_unread import SquashfsUnread
from firmbom.scan import scan

PEB = 4096


def _ec(ec_no: int) -> bytes:
    """A UBI erase-counter header (version 1, vid header at 2048, data at 4096) with its CRC."""
    buf = bytearray(64)
    buf[0:4] = b"UBI#"
    buf[4] = 1
    struct.pack_into(">Q", buf, 8, ec_no)
    struct.pack_into(">II", buf, 16, 2048, 4096)
    struct.pack_into(">I", buf, 60, (~zlib.crc32(bytes(buf[:60]))) & 0xFFFFFFFF)
    return bytes(buf)


def _peb(ec_no: int) -> bytes:
    blk = bytearray(b"\xff" * PEB)
    blk[0:64] = _ec(ec_no)
    blk[2048:2052] = b"UBI!"
    return bytes(blk)


def _ubi_image(n: int) -> bytes:
    return b"".join(_peb(i) for i in range(n))


def _rand(seed: bytes, n: int) -> bytes:
    out = bytearray()
    block = seed
    while len(out) < n:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:n])


def test_probe_length_is_the_whole_run_of_erase_blocks_not_one_block():
    img = _ubi_image(5)
    m = Ubi().probe(io.BytesIO(img), 0, len(img))
    assert m is not None and m.length == 5 * PEB


def test_trailing_erased_blocks_are_not_part_of_the_run_and_a_break_ends_it():
    img = _ubi_image(4) + b"\xff" * PEB * 2
    m = Ubi().probe(io.BytesIO(img), 0, len(img))
    assert m is not None and m.length == 4 * PEB
    broken = _ubi_image(3) + _rand(b"acme", PEB) + _ubi_image(2)
    m = Ubi().probe(io.BytesIO(broken), 0, len(broken))
    assert m is not None and m.length == 3 * PEB


def test_a_single_block_keeps_the_open_ended_match():
    img = _ubi_image(1) + _rand(b"x", 3 * PEB)
    m = Ubi().probe(io.BytesIO(img), 0, len(img))
    assert m is not None and m.length is None


def test_carver_gives_one_region_for_the_whole_image(tmp_path: Path):
    img = _rand(b"head", 1000) + _ubi_image(6) + _rand(b"tail", 3000)
    p = tmp_path / "acme.bin"
    p.write_bytes(img)
    ex = Extractor(tmp_path / "w", isolate=False)
    matches = ex.carve(p, len(img))
    ubi = [m for m in matches if m.handler == "ubi"]
    assert len(ubi) == 1, [(m.offset, m.handler) for m in matches]
    assert ubi[0].offset == 1000 and ubi[0].length == 6 * PEB


def test_squashfs_superblock_declaring_missing_tables_is_reported_as_truncated():
    # a big-endian 4.0 superblock: 128 KiB blocks, xz, 1 MiB declared, 64 KiB present
    sb = bytearray(128)
    sb[0:4] = b"sqsh"
    struct.pack_into(">I", sb, 4, 40)  # inodes
    struct.pack_into(">II", sb, 8, 0, 1 << 20)
    struct.pack_into(">I", sb, 12, 1 << 17)  # block size
    struct.pack_into(">IHHHH", sb, 16, 0, 4, 17, 0, 1)  # fragments, compression, block_log, flags, no_ids
    struct.pack_into(">HH", sb, 28, 4, 0)  # major, minor
    struct.pack_into(">Q", sb, 32, 0)  # root
    struct.pack_into(">Q", sb, 40, 1 << 20)  # bytes_used
    struct.pack_into(">Q", sb, 64, 900_000)  # inode table, in the missing part
    struct.pack_into(">Q", sb, 72, 950_000)  # directory table
    data = bytes(sb) + _rand(b"acme", 64 * 1024 - 128)
    m = SquashfsUnread().probe(io.BytesIO(data), 0, len(data))
    assert m is not None and m.info["kind"] == "truncated"


def test_extract_states_the_reason_and_names_the_container(tmp_path: Path):
    sb = bytearray(128)
    sb[0:4] = b"sqsh"
    struct.pack_into(">I", sb, 4, 12)
    struct.pack_into(">II", sb, 8, 0, 0)
    struct.pack_into(">HH", sb, 28, 3, 76)  # major 3, minor 76: not read by the reader
    data = bytes(sb) + _rand(b"zz", 4096)
    p = tmp_path / "acme-kernel.bin"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    node = next(n for n in tree.nodes if n.fmt == "squashfs-unread")
    assert any("unsupported format" in w for w in node.meta["warnings"]), node.meta


def test_zeroed_superblock_is_not_claimed():
    data = b"sqsh" + b"\x00" * 4092
    assert SquashfsUnread().probe(io.BytesIO(data), 0, len(data)) is None


def test_unexplained_firmware_member_is_reported_as_unknown_format(tmp_path: Path):
    blob = _rand(b"acme member", 200 * 1024)
    z = tmp_path / "acme-update.zip"
    with zipfile.ZipFile(z, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("firmware/acme.bin", blob)
    r = scan(z, tmp_path / "w", isolate=False)
    member = [i for i in r.images if i["path"].endswith("acme.bin")]
    assert member, [i["path"] for i in r.images]
    assert member[0]["status"] != "complete"
    warnings = member[0]["warnings"]
    # one unknown-format line and one generic unexplained line for this node, nothing duplicated
    assert sum("unknown format" in w for w in warnings) == 1, warnings
    assert sum("not explained by any format" in w for w in warnings) == 1, warnings
    assert r.info["scan_status"] == "partial"


def _tar(path: Path, members: dict[str, bytes]) -> Path:
    import tarfile
    with tarfile.open(path, "w") as tf:
        for name, data in members.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return path


def test_a_data_file_of_a_root_file_system_tar_is_an_ordinary_file(tmp_path: Path):
    # a tar of a root file system (etc beside usr): a large data file in it (a locale table, a .pyc) is a file of the
    # tree, not an unexplained firmware-level blob, and the scan is not partial because of it
    t = _tar(tmp_path / "acme-rootfs.tar", {"./etc/os-release": b"ID=acme\n",
                                             "./usr/lib/acme/table.dat": _rand(b"acme table", 200 * 1024)})
    r = scan(t, tmp_path / "w", isolate=False)
    member = [i for i in r.images if i["path"].endswith("table.dat")]
    assert not member or member[0]["status"] == "complete", member
    assert not any("unknown format" in w for i in r.images for w in i["warnings"]), r.images
    assert r.info["scan_status"] != "partial", r.info


def test_unexplained_member_of_an_update_tar_is_still_unknown_format(tmp_path: Path):
    # a vendor update tar (no system layout): its member is firmware-level data and is reported
    t = _tar(tmp_path / "acme-update.tar", {"firmware/acme.bin": _rand(b"acme member", 200 * 1024),
                                            "firmware/version.txt": b"1.0\n"})
    r = scan(t, tmp_path / "w", isolate=False)
    member = [i for i in r.images if i["path"].endswith("acme.bin")]
    assert member and member[0]["status"] != "complete", [i["path"] for i in r.images]
    assert r.info["scan_status"] == "partial"


def test_unexplained_regions_are_described_only_when_every_window_is_high_entropy(tmp_path: Path):
    from types import SimpleNamespace

    from firmbom.scan import _unexplained_entropy

    p = tmp_path / "mixed.bin"
    p.write_bytes(_rand(b"hi", 128 * 1024) + b"\x00" * (128 * 1024))
    view = SimpleNamespace(tree=SimpleNamespace(blob_path=lambda n: p))
    high = SimpleNamespace(meta={"gaps": [[0, 128 * 1024]]}, sha256="a")
    flat = SimpleNamespace(meta={"gaps": [[128 * 1024, 128 * 1024]]}, sha256="a")
    got = _unexplained_entropy(view, high)
    assert got is not None and got["bytes"] == 128 * 1024 and got["min"] >= 7.5
    assert _unexplained_entropy(view, flat) is None
    assert _unexplained_entropy(view, SimpleNamespace(meta={"gaps": []}, sha256="a")) is None


def test_entropy_helpers_measure_uniform_and_flat_data(tmp_path: Path):
    assert byte_entropy(bytes(range(256)) * 4) == 8.0
    assert byte_entropy(b"\x00" * 1000) == 0.0
    p = tmp_path / "e.bin"
    p.write_bytes(_rand(b"entropy", 200 * 1024))
    with open(p, "rb") as f:
        s = window_summary(f, 0, p.stat().st_size)
    assert s["windows"] == 4 and s["min"] > 7.8
