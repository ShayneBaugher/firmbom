"""Real-image findings of round 4 (u4/real): uImage script images, UEFI TE images; fixtures cut from public images."""

from __future__ import annotations

import hashlib
import io
import struct
from pathlib import Path

import pefile

from firmbom.extract.handlers import real4_te as te
from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "real4"


def _nodes(tmp_path, name: str):
    r = scan(FIX / name, tmp_path / "w", isolate=False)
    return {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}


def test_uimage_script_is_the_script_not_a_gzip_payload(tmp_path: Path):
    nodes = _nodes(tmp_path, "tftpboot.scr")
    assert "payload.gz" not in nodes
    sh = [n for p, n in nodes.items() if p.endswith(".sh")]
    assert len(sh) == 1 and sh[0].size == 724


def test_uimage_script_built_by_mkimage(tmp_path: Path):
    nodes = _nodes(tmp_path, "acme-none.scr")
    sh = [n for p, n in nodes.items() if p.endswith(".sh")]
    assert len(sh) == 1 and sh[0].size == len(b"echo hello from acme\nsetenv bootargs console=ttyS0\nboot\n")




def _te_nodes(tmp_path, data: bytes, name: str = "x.te"):
    p = tmp_path / name
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}


def test_te_image_is_rebuilt_as_a_pe(tmp_path: Path):
    raw = (FIX / "pei-small.te").read_bytes()
    nodes = _te_nodes(tmp_path, raw)
    pe_node = next(n for p, n in nodes.items() if p.endswith("image.efi"))
    assert pe_node.fmt == "pe"
    # independent check: pefile reads it, and every section's bytes equal the TE's own bytes at ptr - stripped
    stripped = struct.unpack_from("<H", raw, 6)[0]
    nsec = raw[4]
    f = io.BytesIO(raw)
    fields, secs = te._parse(f, 0, len(raw))
    pe = te.rebuild_pe(f, 0, fields, secs)
    p = pefile.PE(data=pe)
    assert p.FILE_HEADER.Machine == 0xAA64 and p.OPTIONAL_HEADER.Magic == 0x20B
    assert p.OPTIONAL_HEADER.ImageBase == struct.unpack_from("<Q", raw, 16)[0]
    assert p.OPTIONAL_HEADER.AddressOfEntryPoint == struct.unpack_from("<I", raw, 8)[0]
    assert len(p.sections) == nsec
    for s in p.sections:
        a = s.PointerToRawData - stripped
        assert s.get_data() == raw[a:a + s.SizeOfRawData]
    assert hashlib.sha256(pe).hexdigest() == pe_node.sha256


def test_te_hostile_input_is_not_claimed(tmp_path: Path):
    raw = (FIX / "pei-small.te").read_bytes()
    for bad in (raw[:300], raw[:60], b"VZ" + bytes(200), raw[:6] + b"\xff\xff" + raw[8:]):
        p = tmp_path / "bad.te"
        p.write_bytes(bad)
        r = scan(p, tmp_path / "w2", isolate=False)
        assert not any(n.path.endswith("image.efi") for n in r.tree.nodes)

