"""The QNX startup header's signature 0x00ff7eeb is stored in the target's byte order (the IPL's image_scan()
compares it as a native word), so a big-endian image (PowerPC, big-endian Arm/MIPS/SH) starts 00 ff 7e eb. Only
the little-endian bytes were a magic: such an image's startup header was not recognised, and when its imagefs
is compressed nothing of it was found. The big-endian signature now counts when the header's own flags say
big-endian; the fields are then read big-endian."""

from __future__ import annotations

import struct

import pytest

from firmbom.extract.handlers import qnx
from test_qnx_erofs import IFS_ITEMS, _ifs_tree_ok, ifs_image, root_info, scan

BE_SIG = b"\x00\xff\x7e\xeb"


def _be(compress: str | None) -> bytes:
    raw = bytearray(ifs_image(IFS_ITEMS, big=True, startup=True, compress=compress))
    raw[0:4] = BE_SIG
    return bytes(raw)


@pytest.mark.parametrize("compress", [None, "zlib"], ids=["plain", "zlib"])
def test_big_endian_startup_signature(tmp_path, compress):
    img = tmp_path / "be.ifs"
    img.write_bytes(_be(compress))
    tree, out = scan(tmp_path, img)
    _ifs_tree_ok(out)
    info = root_info(tree)
    assert info.get("startup") is True and info.get("endianness") == "big", info
    assert out["startup.bin"][0] == "file"


def test_big_endian_signature_needs_the_big_endian_flag(tmp_path):
    raw = bytearray(_be(None))
    raw[6] &= ~qnx.FLAGS1_BIGENDIAN & 0xFF
    p = tmp_path / "odd.ifs"
    p.write_bytes(bytes(raw))
    with open(p, "rb") as f:
        assert qnx.QnxIfs().probe(f, 0, len(raw)) is None
    st = qnx._parse_startup(_be(None))
    assert st is not None and st["endian"] == ">" and st["startup_size"] == struct.unpack_from(">I", _be(None), 32)[0]
