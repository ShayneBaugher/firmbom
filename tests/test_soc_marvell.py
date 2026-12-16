"""Marvell MVEBU kwbimage (handlers/soc_marvell.py): images written by U-Boot's mkimage (v0 NAND, v1 SPI and UART)."""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.soc_marvell import MarvellKwb

FIX = Path(__file__).parent / "fixtures" / "soc" / "marvell"
DATA = "26439f2adde894fc5470f3c0a34e1c5e1c0001297fb577f7d78ddd50e03617a7"  # the 6,000 bytes mkimage was given


def scan(tmp_path: Path, data: bytes, name: str = "u-boot.kwb"):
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
    warns = [w for n in tree.nodes for w in n.meta.get("warnings", [])]
    return tree, info, out, warns


def test_v1_spi_image_with_a_register_header(tmp_path):
    data = (FIX / "v1_spi.kwb").read_bytes()
    _t, info, out, warns = scan(tmp_path, data)
    assert (info["kwb_version"], info["kwb_boot_from"], info["kwb_header_size"]) == (1, "spi", 56)
    assert info["kwb_load_address"] == "0x800000" and info["kwb_exec_address"] == "0x800000"
    assert info["kwb_header_sum"] == "verified" and info["kwb_payload_sum"] == "verified"
    assert info["kwb_has_register_header"] is True
    assert hashlib.sha256(out["payload.bin"][0]).hexdigest() == DATA
    assert out["header.bin"][0] == data[:56] and len(out["opt_header_0020_register.bin"][0]) == 24
    assert not warns


def test_v1_uart_and_v0_nand_images(tmp_path):
    _t, info, out, warns = scan(tmp_path / "a", (FIX / "v1_uart.kwb").read_bytes())
    assert (info["kwb_boot_from"], info["kwb_header_size"]) == ("uart", 128)
    assert hashlib.sha256(out["payload.bin"][0]).hexdigest() == DATA and not warns
    _t, info, out, warns = scan(tmp_path / "b", (FIX / "v0_nand.kwb").read_bytes())
    assert (info["kwb_version"], info["kwb_boot_from"], info["kwb_header_size"]) == (0, "nand", 512)
    assert info["kwb_payload_sum"] == "verified" and hashlib.sha256(out["payload.bin"][0]).hexdigest() == DATA


def test_a_flipped_payload_bit_is_a_mismatch_and_kept(tmp_path):
    data = bytearray((FIX / "v1_spi.kwb").read_bytes())
    data[3000] ^= 1
    _t, info, out, warns = scan(tmp_path, bytes(data))
    assert info["kwb_payload_sum"] == "mismatch" and "payload.bin" in out and any("word sum" in w for w in warns)


def test_a_damaged_header_is_not_this_format(tmp_path):
    data = bytearray((FIX / "v1_spi.kwb").read_bytes())
    data[12] ^= 1  # source offset: the header sum no longer holds
    img = tmp_path / "x"
    img.write_bytes(bytes(data))
    with open(img, "rb") as f:
        assert MarvellKwb().probe(f, 0, len(data)) is None


def test_truncated_image_is_named_with_a_warning(tmp_path):
    data = (FIX / "v1_spi.kwb").read_bytes()[:3000]
    _t, info, out, warns = scan(tmp_path, data)
    assert "truncated" in info["kwb_payload_sum"] and any("truncated" in w for w in warns)
    assert len(out["payload.bin"][0]) == 3000 - 56


def test_probe_rejects_look_alikes(tmp_path):
    img = tmp_path / "x"
    for data in (b"\x5a" + bytes(200), b"\x5a" + bytes(31), bytes(64), b""):
        img.write_bytes(data)
        with open(img, "rb") as f:
            assert MarvellKwb().probe(f, 0, len(data)) is None


def test_mutation_fuzz_never_raises(tmp_path):
    rnd = random.Random(6)
    for name in ("v1_spi.kwb", "v0_nand.kwb"):
        data = (FIX / name).read_bytes()
        for i in range(25):
            mut = bytearray(data[:rnd.randrange(8, len(data) + 1)])
            for _ in range(4):
                mut[rnd.randrange(len(mut))] = rnd.randrange(256)
            scan(tmp_path / f"{name}{i}", bytes(mut))
