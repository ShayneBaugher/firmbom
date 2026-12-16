"""Nested update packages end to end: SWUpdate .swu, Mender .mender, RAUC .raucb."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_rauc

FIX = Path(__file__).parent / "fixtures" / "arc" / "updates"
RELEASE = hashlib.sha256(b"Acme OS 1.2\n").hexdigest()


def scan(tmp: Path, name: str):
    p = tmp / name
    p.write_bytes((FIX / name).read_bytes())
    return Extractor(tmp / "w").scan(p)


def paths(tree):
    return {n.path: n for n in tree.nodes}


@pytest.mark.parametrize("name,inner", [("acme.swu", "acme.swu/rootfs.squashfs/etc/acme-release"),
                                        ("acme.mender", "acme.mender/data/0000.tar.gz/0000.tar/rootfs.ext4/etc/acme-release"),
                                        ("acme.raucb", "acme.raucb/acme.squashfs/rootfs.img/etc/acme-release")])
def test_update_package_opens_to_rootfs_file(tmp_path, name, inner):
    tree = scan(tmp_path, name)
    nodes = paths(tree)
    assert inner in nodes, sorted(nodes)
    assert nodes[inner].sha256 == RELEASE


def test_swu_keeps_sw_description(tmp_path):
    nodes = paths(scan(tmp_path, "acme.swu"))
    assert nodes["acme.swu/sw-description"].size == 163


def test_rauc_signature_is_a_member_not_a_gap(tmp_path):
    tree = scan(tmp_path, "acme.raucb")
    nodes = paths(tree)
    root = nodes["acme.raucb"]
    assert root.fmt == "rauc-bundle"
    assert nodes["acme.raucb/acme.p7s"].size == 1291
    assert not root.meta.get("gaps")
    assert root.meta["format_info"]["rauc_signature_bytes"] == 1291


def test_rauc_rejects_squashfs_without_trailer(tmp_path):
    sq = tmp_path / "plain.squashfs"
    data = (FIX / "acme.raucb").read_bytes()[:12288]
    sq.write_bytes(data)
    with open(sq, "rb") as f:
        assert arc_rauc.RaucBundle().probe(f, 0, len(data)) is None


def test_rauc_bad_signature_size_rejected(tmp_path):
    data = bytearray((FIX / "acme.raucb").read_bytes())
    data[-8:] = (10 ** 12).to_bytes(8, "big")
    p = tmp_path / "x.raucb"
    p.write_bytes(bytes(data))
    with open(p, "rb") as f:
        assert arc_rauc.RaucBundle().probe(f, 0, len(data)) is None
    data[-8:] = (1291).to_bytes(8, "big")
    data[12288:12290] = b"\x00\x00"  # not DER any more
    p.write_bytes(bytes(data))
    with open(p, "rb") as f:
        assert arc_rauc.RaucBundle().probe(f, 0, len(data)) is None
