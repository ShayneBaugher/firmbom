"""Samsung Exynos SPL with the byte-sum footer (handlers/soc_samsung.py): Debian's real Arndale SPL and variants."""

from __future__ import annotations

import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.soc_samsung import ExynosSpl

FIX = Path(__file__).parent / "fixtures" / "soc" / "samsung"


def scan(tmp_path: Path, data: bytes, name: str = "spl.bin"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / name
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out, info = {}, {}
    for n in tree.nodes:
        info.update(n.meta.get("format_info", {}))
        if n.parent is not None and n.path.startswith(prefix):
            out[n.path[len(prefix):]] = (tree.blob_path(n).read_bytes() if n.kind == "file" else None, n.meta)
    return tree, info, out


def with_footer(body: bytes) -> bytes:
    return body + struct.pack("<I", sum(body) & 0xFFFFFFFF)


def test_real_arndale_spl_checksum_is_verified(tmp_path):
    data = (FIX / "debian_arndale_spl.bin").read_bytes()
    _t, info, out = scan(tmp_path, data)
    assert info["exynos_spl_size"] == 14336 and info["exynos_spl_checksum"] == "0x2788bc"
    assert info["exynos_spl_checksum_check"].startswith("verified")
    assert out["spl_code.bin"][0] == data[:-4] and info["exynos_spl_trailing_ff"] > 0


def test_a_built_image_with_another_size_is_accepted(tmp_path):
    body = b"\x0f\x00\x00\xea" + bytes(random.Random(4).randrange(256) for _ in range(8188 - 4))
    _t, info, _o = scan(tmp_path, with_footer(body))
    assert info["exynos_spl_size"] == 8192


def test_a_flipped_bit_or_wrong_size_or_other_start_is_not_this_format(tmp_path):
    good = (FIX / "debian_arndale_spl.bin").read_bytes()
    bad = bytearray(good)
    bad[5000] ^= 1
    other_start = bytearray(good)
    other_start[3] = 0xE5
    img = tmp_path / "x"
    for data in (bytes(bad), good[:-1024], bytes(other_start), good + b"\0" * 1024, b"\xea", b""):
        img.write_bytes(data)
        with open(img, "rb") as f:
            assert ExynosSpl().probe(f, 0, len(data)) is None
