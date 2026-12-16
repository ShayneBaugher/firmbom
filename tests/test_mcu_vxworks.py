"""VxWorks dosFs (handlers/mcu_vxworks.py): FAT volumes with a VXDOS/VXEXT OEM name.

The images are mkfs.fat / mtools volumes whose OEM name was set to what dosFs writes; no real VxWorks dump was available,
so the format is checked for naming and for reading, not against dosFs output."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.mcu_vxworks import VxworksDosFs

FIX = Path(__file__).parent / "fixtures" / "mcu" / "vxworks"


def expected() -> dict[str, str]:
    out = {}
    for line in (FIX / "files.sha256.txt").read_text().splitlines():
        digest, name = line.split(None, 1)
        out[name.strip()] = digest
    return out


def scan(tmp_path: Path, data: bytes):
    p = tmp_path / "disk.img"
    p.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(p)
    files = {n.path.split("/", 1)[1]: hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
             for n in tree.nodes if n.kind == "file" and "/" in n.path}
    return tree, files


def test_vxdos_volume_is_named_and_read(tmp_path):
    tree, files = scan(tmp_path, (FIX / "vxdos_fat12.img").read_bytes())
    assert files == expected()
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "vxworks_dosfs"
    assert root.meta["format_info"]["oem_name"] == "VXDOS3.0"


def test_vxext_oem_name_is_recognised_too(tmp_path):
    data = bytearray((FIX / "vxdos_fat12.img").read_bytes())
    data[3:11] = b"VXEXT1.0"
    tree, files = scan(tmp_path, bytes(data))
    assert files == expected()
    assert next(n for n in tree.nodes if n.parent is None).fmt == "vxworks_dosfs"


def test_oem_name_without_a_valid_parameter_block_is_not_dosfs():
    blob = bytearray(4096)
    blob[3:11] = b"VXDOS3.0"
    assert VxworksDosFs().probe(io.BytesIO(bytes(blob)), 0, len(blob)) is None
