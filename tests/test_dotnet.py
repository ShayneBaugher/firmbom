""".NET assembly identity from CLR metadata."""

from __future__ import annotations

import hashlib
import struct

from firmbom.analyze.dotnet import assembly_identity
from firmbom.analyze.pe import pe_facts

PUBKEY = bytes(range(160))
REF_TOKEN = bytes.fromhex("b77a5c561934e089")


def _pad4(b: bytes) -> bytes:
    return b + b"\0" * (-len(b) % 4)


def build_assembly(name: str = "Acme.Widgets", version=(13, 0, 0, 0), product_version: str | None = None) -> bytes:
    strings = b"\0" + name.encode() + b"\0mscorlib\0"
    s_name, s_ref = 1, 2 + len(name)
    blob = b"\0" + bytes([0x80 | (len(PUBKEY) >> 8), len(PUBKEY) & 0xFF]) + PUBKEY
    b_key = 1
    b_tok = len(blob)
    blob += bytes([8]) + REF_TOKEN
    valid = (1 << 0x20) | (1 << 0x23)
    tables = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0) + struct.pack("<II", 1, 1)
    tables += struct.pack("<IHHHHIHHH", 0x8004, *version, 1, b_key, s_name, 0)
    tables += struct.pack("<HHHHIHHHH", 4, 0, 0, 0, 0, b_tok, s_ref, 0, 0)
    streams = [("#~", _pad4(tables)), ("#Strings", _pad4(strings)), ("#Blob", _pad4(blob))]
    ver = _pad4(b"v4.0.30319\0")
    head = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(ver)) + ver + struct.pack("<HH", 0, len(streams))
    hdrs_len = sum(8 + len(_pad4(n.encode() + b"\0")) for n, _ in streams)
    off = len(head) + hdrs_len
    hdrs, body = b"", b""
    for n, data in streams:
        hdrs += struct.pack("<II", off + len(body), len(data)) + _pad4(n.encode() + b"\0")
        body += data
    metadata = head + hdrs + body

    va, raw = 0x2000, 0x200
    cli = struct.pack("<IHHII", 72, 2, 5, va + 72, len(metadata)).ljust(72, b"\0")
    section = cli + metadata
    pe = bytearray(raw)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x40)
    pe[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", pe, 0x44, 0x14C, 1, 0, 0, 0, 224, 0x2102)
    opt = 0x58
    struct.pack_into("<H", pe, opt, 0x10B)
    struct.pack_into("<I", pe, opt + 92, 16)
    struct.pack_into("<II", pe, opt + 96 + 8 * 14, va, 72)
    sec = opt + 224
    pe[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", pe, sec + 8, len(section), va, len(_pad4(section)), raw)
    return bytes(pe) + _pad4(section)


def test_assembly_identity():
    d = assembly_identity(build_assembly())
    assert d["name"] == "Acme.Widgets"
    assert d["version"] == "13.0.0.0"
    assert d["runtime"] == "v4.0.30319"
    assert d["public_key_token"] == hashlib.sha1(PUBKEY).digest()[-8:][::-1].hex()
    assert d["refs"] == [{"name": "mscorlib", "version": "4.0.0.0", "culture": None,
                          "public_key_token": "b77a5c561934e089"}]


def test_malformed_inputs_give_none():
    good = build_assembly()
    assert assembly_identity(b"") is None
    assert assembly_identity(b"MZ" + b"\0" * 100) is None
    for cut in range(0, len(good), 37):
        assert assembly_identity(good[:cut]) in (None, assembly_identity(good))
    corrupt = bytearray(good)
    for i in range(0x200, len(corrupt), 7):
        corrupt[i] ^= 0xFF
    assembly_identity(bytes(corrupt))  # must not raise


def test_pe_facts_carry_identity(tmp_path):
    p = tmp_path / "Acme.Widgets.dll"
    p.write_bytes(build_assembly())
    f = pe_facts(p)
    assert f["is_dotnet"]
    assert f["dotnet"]["name"] == "Acme.Widgets"


def test_scan_attributes_assemblies(tmp_path):
    import io
    import json
    import tarfile

    from firmbom.scan import scan
    deps = json.dumps({
        "targets": {".NETCoreApp,Version=v6.0": {
            "Newtonsoft.Json/13.0.3": {"runtime": {"lib/net6.0/Newtonsoft.Json.dll": {}}}}},
        "libraries": {"Newtonsoft.Json/13.0.3": {"type": "package"}},
    }).encode()
    files = {
        "etc/hostname": b"box\n",
        "opt/app/App.deps.json": deps,
        "opt/app/Newtonsoft.Json.dll": build_assembly("Newtonsoft.Json"),
        "opt/app/Acme.Widgets.dll": build_assembly("Acme.Widgets", (2, 1, 0, 0)),
    }
    img = tmp_path / "rootfs.tar"
    with tarfile.open(img, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    res = scan(img, tmp_path / "w", isolate=False)
    by = {}
    for c in res.components:
        by.setdefault(c.name, []).append(c)
    nj = by["Newtonsoft.Json"]
    assert len(nj) == 1 and nj[0].version == "13.0.3" and nj[0].purl.startswith("pkg:nuget/")
    assert any(f.endswith("/opt/app/Newtonsoft.Json.dll") for f in nj[0].files)
    aw = by["Acme.Widgets"]
    assert len(aw) == 1 and aw[0].version == "2.1.0.0"
    assert aw[0].properties["firmbom:dotnet_references"] == "mscorlib"


def test_informational_version():
    from firmbom.analyze.detectors.binary_meta import _informational_version
    assert _informational_version({"ProductVersion": "13.0.3+0a2e291c0d9c"}) == "13.0.3"
    assert _informational_version({"ProductVersion": "4.8.4084.0 built by: NET48REL1"}) == "4.8.4084.0"
    assert _informational_version({"ProductVersion": "8.0.0-rc.2.23479.6+abc"}) == "8.0.0-rc.2.23479.6"
    assert _informational_version({"ProductVersion": "Acme", "FileVersion": "1.2.3.4"}) == "1.2.3.4"
    assert _informational_version({}) is None
