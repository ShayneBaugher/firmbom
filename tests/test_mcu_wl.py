"""ESP-IDF wear-levelling unwrap (handlers/mcu_wl.py) against wl_fatfsgen.py output, plus a model of updateWL."""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import mcu_wl

FIX = Path(__file__).parent / "fixtures" / "mcu" / "wl"
SECTOR = 4096


def expected() -> dict[str, str]:
    out = {}
    for line in (FIX / "tree.sha256.txt").read_text().splitlines():
        digest, name = line.split(None, 1)
        out[name.strip().lstrip("./")] = digest
    return out


def test_generated_partition_unwraps_to_a_fat_volume():
    data = (FIX / "wl_fat.img").read_bytes()
    image, info = mcu_wl.unwrap(data)
    assert info["wl_dummy_position"] == 0 and info["wl_move_count"] == 0
    assert image[510:512] == b"\x55\xaa" and image[3:8] == b"MSDOS"
    # one dummy sector, one config sector and two state sectors are not part of the volume
    assert len(image) == len(data) - 4 * SECTOR


def flash_with(partition: bytes, subtype: int = 0x81) -> bytes:
    table = bytearray(b"\xff" * 0x1000)

    def entry(i, ptype, sub, off, size, label):
        table[i * 32:(i + 1) * 32] = b"\xaa\x50" + bytes([ptype, sub]) + struct.pack("<II", off, size) \
            + label.ljust(16, b"\0") + bytes(4)
    entry(0, 0, 0, 0x10000, 0x10000, b"factory")
    entry(1, 1, subtype, 0x20000, len(partition), b"ffat")
    flash = bytearray(b"\xff" * 0x8000) + bytes(table)
    flash += b"\xff" * (0x10000 - len(flash)) + b"\xe9" + b"\x00" * 0xFFFF
    return bytes(flash) + partition


def test_esp_fat_partition_is_unwrapped_and_its_files_extracted(tmp_path):
    p = tmp_path / "flash.bin"
    p.write_bytes(flash_with((FIX / "wl_fat.img").read_bytes()))
    tree = Extractor(tmp_path / "w").scan(p)
    got = {n.path.split("ffat.files/", 1)[1]: hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
           for n in tree.nodes if n.kind == "file" and "ffat.files/" in n.path}
    exp = expected()
    assert exp and got == exp, (sorted(got), sorted(exp))
    assert any(n.path.endswith("ffat.fat.img") for n in tree.nodes)


def test_a_rotated_partition_still_gives_the_files(tmp_path):
    p = tmp_path / "flash.bin"
    p.write_bytes(flash_with(_rotate((FIX / "wl_fat.img").read_bytes(), 17)))
    tree = Extractor(tmp_path / "w").scan(p)
    got = {n.path.split("ffat.files/", 1)[1]: hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest()
           for n in tree.nodes if n.kind == "file" and "ffat.files/" in n.path}
    assert got == expected()

def _rotate(data: bytes, steps: int) -> bytes:
    """Apply ``steps`` dummy-sector moves exactly as WL_Flash::updateWL does (the model from the source)."""
    size = len(data)
    d = bytearray(data)
    cfg_size = SECTOR
    st = d[size - cfg_size - 2 * mcu_wl_state_size(size):][:64]
    state_size = mcu_wl_state_size(size)
    a1 = size - 2 * state_size - cfg_size
    a2 = size - state_size - cfg_size
    pos0, max_pos, move_count, acc, maxc, block, ver, dev = struct.unpack_from("<8I", d, a1)
    pos = pos0
    for _ in range(steps):
        src = (pos + 1) % max_pos
        d[pos * SECTOR:(pos + 1) * SECTOR] = d[src * SECTOR:(src + 1) * SECTOR]
        for base in (a1, a2):
            rec = b"".join(struct.pack("<I", zlib.crc32(struct.pack("<I", (dev + pos * 4 + i) & 0xFFFFFFFF), 0xFFFFFFFF))
                           for i in range(4))
            d[base + 64 + pos * 16:base + 64 + pos * 16 + 16] = rec
        pos += 1
        if pos >= max_pos:
            pos = 0
            move_count += 1
            if move_count >= max_pos - 1:
                move_count = 0
            for base in (a1, a2):
                d[base:base + state_size] = b"\xff" * state_size
                hdr = struct.pack("<8I", 0, max_pos, move_count, acc, maxc, block, ver, dev) + bytes(28)
                d[base:base + 64] = hdr + struct.pack("<I", zlib.crc32(hdr, 0xFFFFFFFF))
    del st
    return bytes(d)


def mcu_wl_state_size(size: int) -> int:
    return max(SECTOR, -(-(64 + (size // SECTOR) * 16) // SECTOR) * SECTOR)


def test_rotated_dummy_sector_gives_the_same_logical_image():
    data = (FIX / "wl_fat.img").read_bytes()
    plain, info = mcu_wl.unwrap(data)
    pages = len(plain) // SECTOR + 1
    for steps in (1, 5, pages - 1, pages, pages + 3, 2 * pages + 7):
        rotated = _rotate(data, steps)
        got, details = mcu_wl.unwrap(rotated)
        assert got == plain, (steps, details)
        assert details["wl_dummy_position"] == steps % pages


def test_corrupt_config_or_state_is_refused():
    data = bytearray((FIX / "wl_fat.img").read_bytes())
    bad_cfg = bytearray(data)
    bad_cfg[len(data) - SECTOR + 5] ^= 1
    assert mcu_wl.unwrap(bytes(bad_cfg)) is None
    sz = mcu_wl_state_size(len(data))
    bad_state = bytearray(data)
    bad_state[len(data) - SECTOR - 2 * sz + 9] ^= 1
    bad_state[len(data) - SECTOR - sz + 9] ^= 1
    assert mcu_wl.unwrap(bytes(bad_state)) is None


def test_one_good_state_copy_is_enough():
    data = bytearray((FIX / "wl_fat.img").read_bytes())
    sz = mcu_wl_state_size(len(data))
    data[len(data) - SECTOR - 2 * sz + 9] ^= 1
    assert mcu_wl.unwrap(bytes(data)) is not None


def test_plain_fat_and_random_are_not_wl():
    data = (FIX / "wl_fat.img").read_bytes()
    plain, _ = mcu_wl.unwrap(data)
    assert mcu_wl.unwrap(plain) is None
    assert mcu_wl.unwrap(bytes(len(data))) is None
    assert mcu_wl.unwrap(b"\xff" * len(data)) is None
    assert mcu_wl.unwrap(data[:-1]) is None
