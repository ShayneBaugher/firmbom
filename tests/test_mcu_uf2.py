"""UF2 (handlers/mcu_uf2.py): files made by Microsoft's uf2conv.py plus hand-built blocks for the rarer features."""

from __future__ import annotations

import hashlib
import io
import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.mcu_uf2 import Uf2

FIX = Path(__file__).parent / "fixtures" / "mcu" / "uf2"
# sha256 of the original binaries after uf2conv's zero padding to 256-byte pages (see fixtures/mcu/README.md)
SHA_A = "332f2d742ae91d4dbafee0947c4bae2160c86105ebd55e1a4e1f432ef9488603"
SHA_B = "9b9c4ae2602b3df1093dfd75165f7b0f141f5c7104730df7930d3cac623e395b"
SHA_C = "32496cba8bcd4ddad7874e8be089450732d03878a8203dfd4849c6d8d73784d4"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def scan(tmp_path: Path, data: bytes, name: str = "fw.uf2"):
    img = tmp_path / name
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out = {}
    for n in tree.nodes:
        if n.parent is None or not n.path.startswith(prefix):
            continue
        rel = n.path[len(prefix):]
        out[rel] = tree.blob_path(n).read_bytes() if n.kind == "file" else None
    return tree, out


def warns(tree):
    return [w for n in tree.nodes for w in n.meta.get("warnings", [])]


def block(addr, payload, *, flags=0x2000, fam=0x57755A57, no=0, total=1, extra=b"") -> bytes:
    data = (payload + extra).ljust(476, b"\0")
    return struct.pack("<8I", 0x0A324655, 0x9E5D5157, flags, addr, len(payload), no, total, fam) + data \
        + struct.pack("<I", 0x0AB16F30)


def test_single_family_matches_uf2conv(tmp_path):
    tree, out = scan(tmp_path, (FIX / "single.uf2").read_bytes())
    assert list(out) == ["STM32F4-57755a57@0x08000000.bin"]
    assert sha(out["STM32F4-57755a57@0x08000000.bin"]) == SHA_A
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.fmt == "uf2" and not warns(tree)


def test_two_concatenated_families_are_kept_apart(tmp_path):
    tree, out = scan(tmp_path, (FIX / "two_families.uf2").read_bytes())
    assert sha(out["STM32F4-57755a57@0x08000000.bin"]) == SHA_A
    assert sha(out["ESP32-1c5f21b0@0x1c000000.bin"]) == SHA_B


def test_gap_in_one_family_is_filled_with_ff(tmp_path):
    # 0x08000000 (3 KB) and 0x08100000 (2 KB): one address-mapped image, the gap 0xFF
    tree, out = scan(tmp_path, (FIX / "gap_same_family.uf2").read_bytes())
    (img,) = out.values()
    assert len(img) == 0x100000 + 2048
    assert sha(img[:3072]) == SHA_B and sha(img[0x100000:]) == SHA_C
    assert set(img[3072:0x100000]) == {0xFF}


def test_huge_gap_gives_one_file_per_run(tmp_path):
    blocks = [block(0x08000000, b"A" * 256, total=2), block(0x0A000000, b"B" * 256, no=1, total=2)]
    tree, out = scan(tmp_path, b"".join(blocks))
    assert sorted(out.values()) == [b"A" * 256, b"B" * 256]
    assert any("sparse" in w for w in warns(tree))


def test_unaligned_blocks_and_out_of_order_and_duplicates(tmp_path):
    a = bytes(range(200))
    b = bytes(reversed(range(200)))
    blocks = [block(0x1000 + 200, b, no=1, total=2), block(0x1000, a, no=0, total=2),
              block(0x1000, a, no=0, total=2)]
    tree, out = scan(tmp_path, b"".join(blocks))
    assert list(out.values()) == [a + b]
    assert not any("twice" in w for w in warns(tree))


def test_conflicting_duplicate_is_reported(tmp_path):
    blocks = [block(0x2000, b"A" * 64, total=2), block(0x2000, b"B" * 64, no=1, total=2)]
    tree, out = scan(tmp_path, b"".join(blocks))
    assert list(out.values()) == [b"B" * 64]
    assert any("twice" in w for w in warns(tree))


def test_not_main_flash_blocks_are_kept_out_of_the_image(tmp_path):
    blocks = [block(0x0, b"main" * 16, total=2), block(0x0, b"note" * 16, flags=0x2001, no=1, total=2)]
    tree, out = scan(tmp_path, b"".join(blocks))
    assert out["not-main-flash/00000000.bin"] == b"note" * 16
    assert [v for k, v in out.items() if k.endswith(".bin") and "not-main" not in k] == [b"main" * 16]


def test_file_container(tmp_path):
    body = bytes(range(250)) * 2  # 500 bytes in two blocks
    blocks = [block(0, body[:256], flags=0x1000, fam=len(body), no=0, total=2, extra=b"dir/readme.txt\0"),
              block(256, body[256:], flags=0x1000, fam=len(body), no=1, total=2, extra=b"dir/readme.txt\0")]
    tree, out = scan(tmp_path, b"".join(blocks))
    assert out["files/dir/readme.txt"] == body


def test_file_container_absurd_size_does_not_allocate(tmp_path):
    blocks = [block(0, b"x" * 100, flags=0x1000, fam=0x3FFFFFFF, extra=b"big.bin\0")]
    tree, out = scan(tmp_path, b"".join(blocks))
    assert out["files/big.bin"] == b"x" * 100
    assert any("far larger" in w for w in warns(tree))


def test_md5_region_is_verified(tmp_path):
    payload = bytes(random.Random(5).getrandbits(8) for _ in range(256))
    good = hashlib.md5(payload).digest()
    def md5_block(md5):
        tail = struct.pack("<II", 0x3000, 256) + md5
        raw = block(0x3000, payload, flags=0x6000)
        raw = raw[:32 + 476 - 24] + tail + raw[-4:]
        return raw
    tree, out = scan(tmp_path, md5_block(good))
    assert not warns(tree)
    other = tmp_path / "bad"
    other.mkdir()
    tree2, _ = scan(other, md5_block(bytes(16)))
    assert any("MD5" in w for w in warns(tree2))


def test_extension_tags_are_recorded(tmp_path):
    ver = b"1.2.3"
    tag = bytes([4 + len(ver)]) + (0x9FC7BC).to_bytes(3, "little") + ver
    tag = tag.ljust((len(tag) + 3) & ~3, b"\0")
    raw = block(0x0, b"z" * 32, flags=0xA000, extra=tag + bytes(4))
    tree, out = scan(tmp_path, raw)
    root = next(n for n in tree.nodes if n.parent is None)
    assert root.meta["format_info"]["uf2_tags"]["version"] == "1.2.3"


def test_trailing_data_after_blocks_is_left_alone(tmp_path):
    data = (FIX / "single.uf2").read_bytes() + b"\xde\xad\xbe\xef" * 100
    h = Uf2()
    m = h.probe(io.BytesIO(data), 0, len(data))
    assert m is not None and m.length == 18432


def test_truncated_file_keeps_whole_blocks(tmp_path):
    data = (FIX / "single.uf2").read_bytes()[: 512 * 5 + 100]
    tree, out = scan(tmp_path, data)
    (img,) = out.values()
    assert len(img) == 5 * 256


def test_random_data_is_not_uf2():
    rng = random.Random(1)
    blob = bytes(rng.getrandbits(8) for _ in range(4096))
    assert Uf2().probe(io.BytesIO(blob), 0, len(blob)) is None


def test_magic_with_garbage_block_is_not_uf2():
    raw = bytearray(block(0, b"x" * 16))
    raw[-4:] = b"\0\0\0\0"
    assert Uf2().probe(io.BytesIO(bytes(raw)), 0, 512) is None
    raw = bytearray(block(0, b"x" * 16))
    struct.pack_into("<I", raw, 16, 500)  # payload size over 476
    assert Uf2().probe(io.BytesIO(bytes(raw)), 0, 512) is None
