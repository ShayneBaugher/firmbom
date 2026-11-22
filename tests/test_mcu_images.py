"""ESP-IDF partition tables and MCUboot images."""

from __future__ import annotations

import io
import struct
from pathlib import Path

from firmbom.extract.handlers.mcu_images import esp_partitions, mcuboot_image
from firmbom.scan import scan


def _pt_entry(ptype: int, sub: int, off: int, size: int, label: bytes, flags: int = 0) -> bytes:
    return b"\xaa\x50" + struct.pack("<BBII", ptype, sub, off, size) + label.ljust(16, b"\0") + struct.pack("<I", flags)


def _table(entries: list[bytes]) -> bytes:
    return (b"".join(entries) + b"\xeb\xeb" + b"\xff" * 14 + bytes(16)).ljust(0xC00, b"\xff")


APP = b"\xe9\x03\x02\x20" + bytes(20) + b"Booting app\0esp32 firmware body " * 20


def _esp_dump(start: int) -> bytes:
    """A merged flash image whose first byte is flash address ``start`` (0 or the bootloader's 0x1000)."""
    flash = bytearray(b"\xff" * 0x20000)
    flash[0x1000:0x1000 + 64] = b"\xe9\x02\x02\x10" + bytes(60)  # 2nd-stage bootloader
    flash[0x8000:0x8000 + 0xC00] = _table([
        _pt_entry(1, 0x02, 0x9000, 0x6000, b"nvs"),
        _pt_entry(1, 0x01, 0xF000, 0x1000, b"phy_init"),
        _pt_entry(0, 0x00, 0x10000, 0x100000, b"factory"),
    ])
    flash[0x9000:0x9010] = b"NVS-PAGE-HEADER!"
    flash[0x10000:0x10000 + len(APP)] = APP
    return bytes(flash[start:0x10000 + len(APP)])


def test_esp_partition_table_parser():
    t = _table([_pt_entry(1, 2, 0x9000, 0x6000, b"nvs"), _pt_entry(0, 0, 0x10000, 0x1000, b"factory")])
    assert [p[4] for p in esp_partitions(t)] == ["nvs", "factory"]
    assert esp_partitions(_table([_pt_entry(0, 0, 0x10800, 0x1000, b"factory"),
                                  _pt_entry(1, 2, 0x9000, 0x6000, b"nvs")])) is None  # apps are 64K-aligned
    assert esp_partitions(_table([_pt_entry(1, 2, 0x9000, 0x8000, b"a"),
                                  _pt_entry(1, 2, 0xA000, 0x1000, b"b")])) is None  # overlap
    assert esp_partitions(_table([_pt_entry(1, 2, 0x9000, 0x6000, b"nvs")])) is None  # a lone entry


def test_esp_flash_dump_split_into_partitions(tmp_path: Path):
    for start in (0, 0x1000):
        p = tmp_path / f"flash{start:x}.bin"
        p.write_bytes(_esp_dump(start))
        r = scan(p, tmp_path / f"w{start:x}", isolate=False)
        parts = {n.path.rsplit("/", 1)[-1]: n for n in r.tree.nodes if n.meta.get("esp_partition_type")}
        assert set(parts) == {"nvs.bin", "phy_init.bin", "factory.bin"}, start
        assert parts["factory.bin"].meta["flash_offset"] == "0x10000"
        assert parts["nvs.bin"].meta["esp_partition_subtype"] == "nvs"
        assert parts["factory.bin"].size == len(APP)  # clipped at the end of the dump


def _mcuboot(version=(1, 2, 3, 0), flags=0, sig=0x22, protected=True) -> bytes:
    body = b"Booting Zephyr OS build v3.5.0\0" + b"\x01" * 200
    hsize = 0x200
    prot = b""
    if protected:
        prot_body = struct.pack("<HH", 0x50, 4) + struct.pack("<I", 7)
        prot = struct.pack("<HH", 0x6908, 4 + len(prot_body)) + prot_body
    tlvs = struct.pack("<HH", 0x10, 32) + bytes(32) + struct.pack("<HH", sig, 64) + bytes(64)
    info = struct.pack("<HH", 0x6907, 4 + len(tlvs)) + tlvs
    hdr = struct.pack("<IIHHII", 0x96F3B83D, 0, hsize, len(prot), len(body), flags) + struct.pack("<BBHI", *version)
    return (hdr + bytes(4)).ljust(hsize, b"\0") + body + prot + info


def test_mcuboot_header_parser():
    img = _mcuboot()
    d = mcuboot_image(io.BytesIO(img), 0, len(img))
    assert d["version"] == "1.2.3" and d["length"] == len(img) and 0x22 in d["tlv_types"]
    assert mcuboot_image(io.BytesIO(_mcuboot(version=(2, 0, 1, 42))), 0, 10_000)["version"] == "2.0.1+42"
    assert mcuboot_image(io.BytesIO(img[:-10]), 0, len(img) - 10) is None  # TLV area cut short
    assert mcuboot_image(io.BytesIO(_mcuboot(protected=False)), 0, 10_000) is not None


def test_mcuboot_image_versioned_and_rtos_kept_separate(tmp_path: Path):
    p = tmp_path / "zephyr.signed.bin"
    p.write_bytes(_mcuboot(version=(1, 4, 0, 9)))
    r = scan(p, tmp_path / "w", isolate=False)
    by = {(c.name, c.version): c for c in r.components}
    app = by[("zephyr", "1.4.0+9")]
    assert app.type == "firmware"
    assert app.properties["firmbom:mcuboot_signature"] == "ECDSA-P256"
    assert app.properties["firmbom:mcuboot_security_counter"] == "present"
    assert any(n == "zephyr" and v == "3.5.0" for n, v in by), sorted(by)  # the RTOS inside is its own component


def _bin_cpio_entry(name: bytes, data: bytes, mode: int) -> bytes:
    n = name + b"\0"
    hdr = struct.pack("<13H", 0o070707, 0, 1, mode, 0, 0, 1, 0, 0, 0, len(n), len(data) >> 16, len(data) & 0xFFFF)
    out = hdr + n + (b"\0" if len(n) % 2 else b"")
    return out + data + (b"\0" if len(data) % 2 else b"")


def test_binary_cpio_needs_a_real_first_entry(tmp_path: Path):
    good = _bin_cpio_entry(b"etc/version", b"build 7\n", 0o100644) + _bin_cpio_entry(b"TRAILER!!!", b"", 0)
    junk = b"\x55" * 64 + b"\xc7\x71" + bytes(18) + b"\x08\x00" + b"\x00\x00\x10\x00" + b"\x01\x02\xfe\xff" * 64
    p = tmp_path / "blob.bin"
    p.write_bytes(b"\xaa" * 512 + good + b"\xbb" * 512 + junk)
    r = scan(p, tmp_path / "w", isolate=False)
    carved = [n for n in r.tree.nodes if n.fmt == "cpio"]
    assert len(carved) == 1
    assert any(n.path.endswith("etc/version") for n in r.tree.nodes)
