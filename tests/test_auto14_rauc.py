"""RAUC verity bundles: the dm-verity tree is recomputed from the signed manifest's hash, salt and size."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto14" / "rauc" / "verity.raucb"
UPD = Path(__file__).parent / "fixtures" / "arc" / "updates" / "acme.raucb"
TREE_AT = 24576  # squashfs padded to 4 KiB, then the 4 KiB hash tree


def scan(tmp: Path, data: bytes, name="v.raucb"):
    p = tmp / name
    p.write_bytes(data)
    tree = Extractor(tmp / "w").scan(p)
    return {n.path: n for n in tree.nodes}, tree


def test_verity_tree_verified_and_not_a_gap(tmp_path):
    nodes, _ = scan(tmp_path, FIX.read_bytes())
    root = nodes["v.raucb"]
    v = root.meta["format_info"]["rauc_verity"]
    assert v["hash_tree"] == "verified"
    assert v["root_hash"] == "6ea11bfbe308be3c1a55e76f9c57f4c7a8cb56ca004d6c8a24f062ed4b652a4f"
    assert v["tree_bytes"] == 4096
    sq = nodes["v.raucb/v.squashfs"]
    assert sq.size == TREE_AT and not sq.meta.get("gaps")
    assert "v.raucb/v.squashfs/rootfs.img" in nodes


def test_tampered_tree_is_reported_and_kept(tmp_path):
    d = bytearray(FIX.read_bytes())
    d[TREE_AT + 40] ^= 1
    nodes, _ = scan(tmp_path, bytes(d))
    v = nodes["v.raucb"].meta["format_info"]["rauc_verity"]
    assert v["hash_tree"] == "root hash matches; stored tree differs"
    assert nodes["v.raucb/v.squashfs"].size == TREE_AT + 4096


def test_tampered_payload_changes_root(tmp_path):
    d = bytearray(FIX.read_bytes())
    d[10000] ^= 1  # inside the squashfs data
    nodes, _ = scan(tmp_path, bytes(d))
    assert nodes["v.raucb"].meta["format_info"]["rauc_verity"]["hash_tree"] == "root hash differs from the manifest"


def test_manifest_hash_edit_is_detected(tmp_path):
    d = bytearray(FIX.read_bytes())
    i = d.index(b"verity-hash=") + len(b"verity-hash=")
    d[i] = ord("7") if d[i] != ord("7") else ord("8")
    nodes, _ = scan(tmp_path, bytes(d))
    assert nodes["v.raucb"].meta["format_info"]["rauc_verity"]["hash_tree"] == "root hash differs from the manifest"


def test_absurd_verity_size_is_inconsistent_not_a_crash(tmp_path):
    d = bytearray(FIX.read_bytes())
    i = d.index(b"verity-size=4096")
    d[i + 12:i + 16] = b"8192"
    nodes, _ = scan(tmp_path, bytes(d))
    assert nodes["v.raucb"].meta["format_info"]["rauc_verity"]["hash_tree"].startswith("layout inconsistent")


def test_plain_bundle_has_no_verity_record(tmp_path):
    nodes, _ = scan(tmp_path, UPD.read_bytes(), "acme.raucb")
    assert "rauc_verity" not in nodes["acme.raucb"].meta["format_info"]
