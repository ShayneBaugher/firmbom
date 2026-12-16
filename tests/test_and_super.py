"""Android dynamic partitions (and_super.py): every metadata slot, metadata-only images, damaged copies.

The images are written by ``lp_image`` below from the structure definitions in AOSP ``metadata_format.h``. The
builder was checked against reality: given the parsed contents of the ``super_empty.img`` of a real LineageOS release
(written by ``lpmake``), ``lp_image(metadata_only=True)`` reproduces that file byte for byte.
"""

from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor

SECTOR = 512
MMAX = 4096


def _pad(b: bytes, n: int) -> bytes:
    return b + b"\x00" * (n - len(b))


def metadata(parts, groups, devices, extents, *, minor=0, flags=0) -> bytes:
    """parts: (name, attrs, first_extent, num_extents, group_index); extents: (sectors, type, data, source)."""
    ptab = b"".join(struct.pack("<36sIIII", n.encode(), a, fe, ne, g) for n, a, fe, ne, g in parts)
    etab = b"".join(struct.pack("<QIQI", *e) for e in extents)
    gtab = b"".join(struct.pack("<36sIQ", n.encode(), fl, mx) for n, fl, mx in groups)
    dtab = b"".join(struct.pack("<QIIQ36sI", fs, 1 << 20, 0, sz, n.encode(), fl) for fs, sz, n, fl in devices)
    tables = ptab + etab + gtab + dtab
    descs = struct.pack("<12I", 0, len(parts), 52, len(ptab), len(extents), 24, len(ptab) + len(etab), len(groups), 48,
                        len(ptab) + len(etab) + len(gtab), len(devices), 64)
    hsize = 256 if minor >= 2 else 128
    hdr = struct.pack("<IHHI", 0x414C5030, 10, minor, hsize) + bytes(32) + struct.pack("<I", len(tables))
    hdr += hashlib.sha256(tables).digest() + descs
    hdr += struct.pack("<I", flags) + bytes(124) if hsize == 256 else b""
    hdr = hdr[:12] + hashlib.sha256(hdr[:12] + bytes(32) + hdr[44:]).digest() + hdr[44:]
    return hdr + tables


def geometry(slots: int, lbs: int = 4096) -> bytes:
    g = struct.pack("<II", 0x616C4467, 52) + bytes(32) + struct.pack("<III", MMAX, slots, lbs)
    return g[:8] + hashlib.sha256(g[:8] + bytes(32) + g[40:]).digest() + g[40:]


def lp_image(slot_meta: list[bytes], data: dict[int, bytes], *, metadata_only: bool = False, size: int = 1 << 20) -> bytes:
    """Full super (4096 reserved, two geometry copies, primary and backup metadata for each slot, data at ``data``
    sector numbers) or, with ``metadata_only``, geometry at 0 and one metadata copy at 4096."""
    g = geometry(len(slot_meta))
    if metadata_only:
        return _pad(g, 4096) + slot_meta[0]
    img = bytearray(size)
    img[4096:4096 + len(g)] = g
    img[8192:8192 + len(g)] = g
    n = len(slot_meta)
    for i, md in enumerate(slot_meta):
        img[12288 + i * MMAX:12288 + i * MMAX + len(md)] = md
        img[12288 + (n + i) * MMAX:12288 + (n + i) * MMAX + len(md)] = md
    for sector, blob in data.items():
        img[sector * SECTOR:sector * SECTOR + len(blob)] = blob
    return bytes(img)


def _scan(tmp_path: Path, data: bytes, name: str = "super.img"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def _files(tree) -> dict[str, bytes]:
    return {n.path.rsplit("/", 1)[-1]: tree.blob_path(n).read_bytes() for n in tree.nodes
            if n.kind == "file" and n.path.endswith(".img") and n.path.count("/") == 1}


GROUPS = [("default", 0, 0), ("acme_dynamic_partitions", 0, 1 << 20)]
DEVS = [(2048, 8 << 20, "super", 0)]
SYS_A, SYS_B2 = b"A" * 4096, b"B" * 2048


def _ab_image(**kw):
    """Slot 0: system_a (8 sectors at 100), system_b empty. Slot 1: the same system_a, system_b now 4 sectors at 200,
    plus a zero-filled vendor_a."""
    parts0 = [("system_a", 3, 0, 1, 1), ("system_b", 3, 1, 0, 1)]
    ext0 = [(8, 0, 100, 0)]
    parts1 = [("system_a", 3, 0, 1, 1), ("system_b", 7, 1, 1, 1), ("vendor_a", 3, 2, 1, 1)]
    ext1 = [(8, 0, 100, 0), (4, 0, 200, 0), (2, 1, 0, 0)]
    m0 = metadata(parts0, GROUPS, DEVS, ext0, minor=2, flags=1)
    m1 = metadata(parts1, GROUPS, DEVS, ext1, minor=1)
    return lp_image([m0, m1], {100: SYS_A, 200: SYS_B2}, **kw)


def test_all_slots_are_read(tmp_path):
    tree = _scan(tmp_path, _ab_image())
    root = tree.nodes[0]
    assert root.fmt == "android-super"
    files = _files(tree)
    # system_b is empty in slot 0, so the slot-1 content is its first image and keeps the plain name
    assert files == {"system_a.img": SYS_A, "system_b.img": SYS_B2,
                     "vendor_a.img": bytes(1024)}
    lp = root.meta["format_info"]["lp"]
    assert lp["version"] == "10.2" and lp["slots"] == 2 and lp["slots_valid"] == [True, True]
    assert lp["flags"] == ["virtual_ab_device"] and lp["metadata_only"] is False
    assert lp["groups"][1] == {"name": "acme_dynamic_partitions", "flags": 0, "max_size": 1 << 20}
    assert lp["block_devices"][0]["name"] == "super" and lp["block_devices"][0]["size"] == 8 << 20
    rows = {(r["name"], r["slot"]): r for r in lp["listed"]}
    assert rows[("system_a", 0)]["group"] == "acme_dynamic_partitions"
    assert rows[("system_a", 0)]["attributes"] == ["readonly", "slot_suffixed"]
    assert rows[("system_b", 1)]["attributes"] == ["readonly", "slot_suffixed", "updated"]
    assert ("system_a", 1) not in rows  # identical to slot 0: listed once


def test_metadata_only_image_is_named_and_lists_its_partitions(tmp_path):
    md = metadata([("system", 0, 0, 0, 1), ("vendor", 0, 0, 0, 1)], GROUPS, DEVS, [])
    tree = _scan(tmp_path, lp_image([md, md], {}, metadata_only=True), "super_empty.img")
    root = tree.nodes[0]
    assert root.fmt == "android-super"
    lp = root.meta["format_info"]["lp"]
    assert lp["metadata_only"] is True and [r["name"] for r in lp["listed"]] == ["system", "vendor"]
    assert lp["groups"][1]["max_size"] == 1 << 20
    assert _files(tree) == {}
    assert any(n.kind == "other" for n in tree.nodes)


def test_damaged_primary_falls_back_to_the_backup_copy(tmp_path):
    img = bytearray(_ab_image())
    img[12288 + 20] ^= 0xFF  # slot 0 primary: header checksum no longer matches
    tree = _scan(tmp_path, bytes(img))
    root = tree.nodes[0]
    assert _files(tree)["system_a.img"] == SYS_A
    assert root.meta["format_info"]["lp"]["backup_slots"] == [0]
    assert any("backup copy" in w for w in root.meta["warnings"])


def test_retrofit_and_truncated_partitions_are_closed_with_a_reason(tmp_path):
    parts = [("system_a", 3, 0, 1, 0), ("vendor_a", 3, 1, 1, 0), ("odm_a", 3, 2, 1, 0)]
    ext = [(8, 0, 100, 0), (8, 0, 100, 1), (8, 0, 100000, 0)]  # the third points far past the end of the image
    md = metadata(parts, GROUPS, DEVS, ext)
    tree = _scan(tmp_path, lp_image([md], {100: SYS_A}))
    root = tree.nodes[0]
    assert list(_files(tree)) == ["system_a.img"]
    closed = {c["name"]: c["reason"] for c in root.meta["format_info"]["lp"]["closed"]}
    assert "retrofit" in closed["vendor_a"] and "truncated" in closed["odm_a"]
    assert len(root.meta["warnings"]) == 2


def test_bad_checksums_and_hostile_counts_are_not_lp(tmp_path):
    good = _ab_image()
    bad = bytearray(good)
    bad[4096 + 45] ^= 1  # geometry checksum, and its backup copy at 8192 is intact: still readable
    assert _scan(tmp_path / "a", bytes(bad)).nodes[0].fmt == "android-super"
    bad[8192 + 45] ^= 1  # both geometry copies damaged
    assert _scan(tmp_path / "b", bytes(bad)).nodes[0].fmt != "android-super"
    # a table descriptor that claims millions of partitions
    md = bytearray(metadata([("system_a", 3, 0, 1, 0)], GROUPS, DEVS, [(8, 0, 100, 0)]))
    struct.pack_into("<I", md, 84, 1 << 30)
    md[12:44] = bytes(32)
    md[12:44] = hashlib.sha256(bytes(md[:128])).digest()
    img = bytearray(lp_image([bytes(md)], {}))
    assert _scan(tmp_path / "c", bytes(img)).nodes[0].fmt != "android-super"


def test_random_data_with_geometry_magic_is_not_lp(tmp_path):
    blob = bytearray(os.urandom(70000))
    blob[4096:4100] = struct.pack("<I", 0x616C4467)
    assert _scan(tmp_path, bytes(blob)).nodes[0].fmt != "android-super"
    blob[0:4] = struct.pack("<I", 0x616C4467)
    assert _scan(tmp_path / "z", bytes(blob)).nodes[0].fmt != "android-super"


def test_zero_extent_partition_is_emitted_as_zeros(tmp_path):
    md = metadata([("scratch", 0, 0, 1, 0)], GROUPS, DEVS, [(16, 1, 0, 0)])
    tree = _scan(tmp_path, lp_image([md], {}))
    assert _files(tree) == {"scratch.img": bytes(8192)}


def test_committed_fixtures_open(tmp_path):
    """The two images in tests/fixtures/and also seed the fuzzer (bench fuzz android-lp)."""
    fx = Path(__file__).parent / "fixtures" / "and"
    tree = _scan(tmp_path / "ab", (fx / "acme_super_ab.img").read_bytes())
    assert set(_files(tree)) == {"system_a.img", "system_b.img", "vendor_a.img"}
    tree = _scan(tmp_path / "empty", (fx / "acme_super_empty.img").read_bytes())
    assert tree.nodes[0].fmt == "android-super"
    assert tree.nodes[0].meta["format_info"]["lp"]["metadata_only"] is True
