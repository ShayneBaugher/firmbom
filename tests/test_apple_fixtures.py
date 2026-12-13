"""Real Apple images from the dfvfs test data: HFS+, UDIF/zlib, sparse image, Apple Partition Map, classic HFS."""

import gzip
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "disks"


def _scan(tmp_path, name):
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / name
    img.write_bytes(gzip.decompress((FIX / f"{name}.gz").read_bytes()))
    tree = Extractor(tmp_path / "w").scan(img)
    return tree, {n.path.split(name + "/", 1)[1]: n for n in tree.nodes if name + "/" in n.path}


@pytest.mark.parametrize("name,prefix", [("hfsplus.raw", ""), ("hfsplus_zlib.dmg", "disk.raw/disk_image.img/"),
                                         ("hfsplus.sparseimage", "disk.raw/disk_image.img/"),
                                         ("apm.dmg", "p2-Apple_HFS.img/")])
def test_hfsplus_real_images(tmp_path, name, prefix):
    tree, nodes = _scan(tmp_path, name)
    n = nodes[prefix + "passwords.txt"]
    assert n.size == 116 and b"\n" in tree.blob_path(n).read_bytes()
    assert nodes[prefix + "a_directory/a_file"].size == 53
    assert nodes[prefix + "a_link"].kind == "symlink"


def test_classic_hfs_is_reported(tmp_path):
    tree, nodes = _scan(tmp_path, "hfs.raw")
    assert nodes["hfs-classic"].kind == "other"
