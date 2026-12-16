"""Real-image findings of round 4 (u4/real): uImage script images, UEFI TE images; fixtures cut from public images."""

from __future__ import annotations

import gzip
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
    # independent check: pefile reads it, and every section's bytes equal the TE's own bytes at ptr - stripped + 40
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
        a = s.PointerToRawData - stripped + 40
        assert s.get_data() == raw[a:a + s.SizeOfRawData]
    assert hashlib.sha256(pe).hexdigest() == pe_node.sha256


def test_te_hostile_input_is_not_claimed(tmp_path: Path):
    raw = (FIX / "pei-small.te").read_bytes()
    for bad in (raw[:300], raw[:60], b"VZ" + bytes(200), raw[:6] + b"\xff\xff" + raw[8:]):
        p = tmp_path / "bad.te"
        p.write_bytes(bad)
        r = scan(p, tmp_path / "w2", isolate=False)
        assert not any(n.path.endswith("image.efi") for n in r.tree.nodes)

def _varstore(tmp_path):
    p = tmp_path / "VARS.fd"
    p.write_bytes(gzip.decompress((FIX / "OVMF_VARS_4M.ms.fd.gz").read_bytes()))
    return p


def test_varstore_variables_and_secure_boot_certificates(tmp_path: Path):
    p = _varstore(tmp_path)
    r = scan(p, tmp_path / "w", isolate=False)
    nodes = {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}
    size = {k.split("/")[-1]: n.size for k, n in nodes.items() if k.endswith(".bin")}
    # the sizes virt-fw-vars (python package virt-firmware) lists for the variables in force
    assert size["db-D719B2CB-3D3A-4596-A3BC-DAD00E67656F.bin"] == 7636
    assert size["dbx-D719B2CB-3D3A-4596-A3BC-DAD00E67656F.bin"] == 76
    assert size["KEK-8BE4DF61-93CA-11D2-AA0D-00E098032B8C.bin"] == 3936
    assert size["PK-8BE4DF61-93CA-11D2-AA0D-00E098032B8C.bin"] == 870
    assert len([k for k in size]) == 30
    certs = [n for k, n in nodes.items() if ".certs/" in k and k.endswith(".der")]
    assert len(certs) == 5 + 3 + 1
    assert all(n.size > 300 for n in certs)
    assert any(c.name == "Microsoft UEFI CA 2023" for c in r.components)


def test_varstore_damaged_is_not_claimed(tmp_path: Path):
    raw = bytearray(gzip.decompress((FIX / "OVMF_VARS_4M.ms.fd.gz").read_bytes()))
    for bad in (bytes(raw[:2000]), bytes(raw[:72 + 28]) + b"\xff" * 200, bytes(raw[:100]) + b"\x00" * 500):
        p = tmp_path / "bad.fd"
        p.write_bytes(bad)
        r = scan(p, tmp_path / "w", isolate=False)
        assert not any(".certs/" in n.path for n in r.tree.nodes)



def test_ext4_fast_symlink_with_an_xattr_block(tmp_path: Path):
    p = tmp_path / "x.img"
    p.write_bytes(gzip.decompress((FIX / "ext4-xattr-symlink.img.gz").read_bytes()))
    r = scan(p, tmp_path / "w", isolate=False)
    nodes = {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}
    assert nodes["lib/libreal.so"].link_target == "libreal.so.1"
    assert nodes["lib/other.so"].link_target == "/usr/lib/very/long/target/that/is/under/sixty/chars.so"
    assert not (r.tree.nodes[0].meta or {}).get("warnings")


def test_zstd_frame_whose_first_block_is_larger_than_the_probe_input(tmp_path: Path):
    import random

    r = random.Random(7)
    alpha = bytes(range(33, 127))
    plain = bytes(r.choice(alpha) for _ in range(200000))
    p = tmp_path / "ascii.zst"
    p.write_bytes((FIX / "ascii-200k.zst").read_bytes())
    res = scan(p, tmp_path / "w", isolate=False)
    out = [n for n in res.tree.nodes if n.path.startswith("ascii.zst/")]
    assert len(out) == 1 and out[0].size == len(plain)
    assert out[0].sha256 == hashlib.sha256(plain).hexdigest()
