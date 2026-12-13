"""Installer formats: MSI (CFB), NSIS, SFX overlays, makeself-style shell installers, plus hostile inputs."""

from __future__ import annotations

import gzip
import hashlib
import io
import lzma
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

from firmbom.extract.cfb import Cfb, CfbError
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.msi import decode_name

import pytest


# ------------------------------------------------------------------------------------------ builders
def make_cab(files: dict[str, bytes]) -> bytes:
    stream = b"".join(files.values())
    block = struct.pack("<IHH", 0, len(stream), len(stream)) + stream
    cff, off = b"", 0
    for name, data in files.items():
        cff += struct.pack("<IIHHHH", len(data), off, 0, 0x5A21, 0, 0x20) + name.encode() + b"\0"
        off += len(data)
    data_start = 36 + 8 + len(cff)
    total = data_start + len(block)
    hdr = b"MSCF" + struct.pack("<IIIII", 0, total, 0, 44, 0) + struct.pack("<BBHHHHH", 3, 1, 1, len(files), 0, 0, 0)
    return hdr + struct.pack("<IHH", data_start, 1, 0) + cff + block


_ALPHA = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"


def enc_name(s: str) -> str:
    out = ""
    if s.startswith("!"):
        out, s = chr(0x4840), s[1:]
    i = 0
    while i < len(s):
        if i + 1 < len(s) and s[i] in _ALPHA and s[i + 1] in _ALPHA:
            out += chr(0x3800 + _ALPHA.index(s[i]) + (_ALPHA.index(s[i + 1]) << 6))
            i += 2
        elif s[i] in _ALPHA:
            out += chr(0x4800 + _ALPHA.index(s[i]))
            i += 1
        else:
            out += s[i]
            i += 1
    return out


def make_cfb(streams: dict[str, bytes], clsid: bytes = b"\x84\x10\x0c\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46") -> bytes:
    """A v3 compound file with every stream in regular sectors (mini-stream cutoff 0)."""
    nd = ((len(streams) + 1) * 128 + 511) // 512  # directory sectors: 1 .. nd (sector 0 is the FAT)
    secs: list[bytes] = []
    fat: list[int] = [0xFFFFFFFD] + [i + 2 if i + 1 < nd else 0xFFFFFFFE for i in range(nd)]

    def alloc(data: bytes) -> int:
        n = max(1, (len(data) + 511) // 512)
        first = len(secs) + 1 + nd
        for i in range(n):
            secs.append(data[i * 512:(i + 1) * 512].ljust(512, b"\0"))
            fat.append(first + i + 1 if i + 1 < n else 0xFFFFFFFE)
        return first

    ents = [(name, alloc(data) if data else 0xFFFFFFFE, len(data)) for name, data in streams.items()]

    def entry(name: str, typ: int, right: int, child: int, start: int, size: int, clsid_: bytes = b"\0" * 16) -> bytes:
        nb = name.encode("utf-16-le") + b"\0\0"
        return (nb.ljust(64, b"\0") + struct.pack("<HBB", len(nb), typ, 1) + struct.pack("<III", 0xFFFFFFFF, right, child)
                + clsid_ + b"\0" * 20 + struct.pack("<IQ", start, size))

    d = [entry("Root Entry", 5, 0xFFFFFFFF, 1 if ents else 0xFFFFFFFF, 0xFFFFFFFE, 0, clsid)]
    for i, (name, start, size) in enumerate(ents):
        d.append(entry(name, 2, i + 2 if i + 1 < len(ents) else 0xFFFFFFFF, 0xFFFFFFFF, start, size))
    dirdata = b"".join(d).ljust(nd * 512, b"\0")
    assert len(fat) <= 128
    fat_bytes = struct.pack("<128I", *(fat + [0xFFFFFFFF] * (128 - len(fat))))
    hdr = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
           + struct.pack("<IIIIIIIII", 0, 1, 1, 0, 0, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0)
           + struct.pack("<109I", 0, *([0xFFFFFFFF] * 108)))
    return hdr.ljust(512, b"\0") + fat_bytes + dirdata + b"".join(secs)

def make_msi(files: dict[str, tuple[str, bytes]], cab_name: str = "files.cab", embed: bool = True,
             props: dict[str, str] | None = None) -> bytes:
    """files: File key -> (install name, content); one component, one directory under ProgramFiles."""
    strings: list[str] = [""]

    def s(v: str) -> int:
        if v not in strings:
            strings.append(v)
        return strings.index(v)

    def table(rows: list[tuple]) -> list[tuple]:
        return rows

    schema = {
        "File": [("File", "s"), ("Component_", "s"), ("FileName", "s"), ("FileSize", "i4"), ("Version", "s"),
                 ("Language", "s"), ("Attributes", "i2"), ("Sequence", "i2")],
        "Component": [("Component", "s"), ("ComponentId", "s"), ("Directory_", "s"), ("Attributes", "i2"),
                      ("Condition", "s"), ("KeyPath", "s")],
        "Directory": [("Directory", "s"), ("Directory_Parent", "s"), ("DefaultDir", "s")],
        "Media": [("DiskId", "i2"), ("LastSequence", "i2"), ("DiskPrompt", "s"), ("Cabinet", "s"),
                  ("VolumeLabel", "s"), ("Source", "s")],
        "Property": [("Property", "s"), ("Value", "s")],
    }
    p = {"ProductName": "Acme Widget 1.2", "ProductVersion": "1.2.0.0", "Manufacturer": "Acme Corp"}
    p.update(props or {})
    data = {
        "File": [(k, "C1", "SHORT~1|" + name, len(c), "", "", 0, i + 1) for i, (k, (name, c)) in enumerate(files.items())],
        "Component": [("C1", "{ID}", "INSTALLDIR", 0, "", "")],
        "Directory": [("TARGETDIR", "", "SourceDir"), ("ProgramFilesFolder", "TARGETDIR", "."),
                      ("INSTALLDIR", "ProgramFilesFolder", "ACME~1|Acme Widget")],
        "Media": [(1, len(files), "", ("#" if embed else "") + cab_name, "", "")],
        "Property": [(k, v) for k, v in p.items()],
    }
    streams: dict[str, bytes] = {}
    col_rows = []
    for t, cols in schema.items():
        s(t)
        for n, (cn, ty) in enumerate(cols, 1):
            code = {"s": 0x0D48, "i2": 0x0502, "i4": 0x0504}[ty]
            col_rows.append((s(t), n, s(cn), code))
    for t, cols in schema.items():
        rows = data[t]
        out = b""
        for ci, (cn, ty) in enumerate(cols):
            for r in rows:
                v = r[ci]
                if ty == "s":
                    out += struct.pack("<H", s(v) if v else 0)
                elif ty == "i2":
                    out += struct.pack("<H", (v | 0x8000) if v else 0)
                else:
                    out += struct.pack("<I", (v | 0x80000000) if v else 0)
        streams[enc_name("!" + t)] = out
    cols_stream = (b"".join(struct.pack("<H", r[0]) for r in col_rows) + b"".join(struct.pack("<H", r[1] | 0x8000) for r in col_rows)
                   + b"".join(struct.pack("<H", r[2]) for r in col_rows) + b"".join(struct.pack("<H", r[3]) for r in col_rows))
    streams[enc_name("!_Columns")] = cols_stream
    # strings were interned while encoding: write the pool last
    pool = struct.pack("<I", 1252) + b"".join(struct.pack("<HH", len(x.encode()), 1) if x else struct.pack("<HH", 0, 0)
                                               for x in strings[1:])
    # index 0 is the null string and has no pool entry
    streams[enc_name("!_StringPool")] = pool
    streams[enc_name("!_StringData")] = b"".join(x.encode() for x in strings[1:])
    if embed:
        streams[enc_name(cab_name)] = make_cab({k: c for k, (_n, c) in files.items()})
    return make_cfb(streams)


def make_pe(overlay: bytes = b"", sections: list[tuple[bytes, bytes]] | None = None) -> bytes:
    """A minimal PE32: one .text section of 512 bytes, then ``overlay``."""
    sections = sections or [(b".text", b"\x90" * 512)]
    nsec = len(sections)
    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<I", opt, 60, 0x200)  # size of headers
    struct.pack_into("<I", opt, 92, 16)
    hdr = bytearray(b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40))
    hdr += b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, nsec, 0, 0, 0, 224, 0x102) + bytes(opt)
    raw_ptr = 0x200
    body = b""
    for i, (name, data) in enumerate(sections):
        data = data.ljust(((len(data) + 511) // 512) * 512, b"\0")
        hdr += name.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", len(data), 0x1000 * (i + 1), len(data), raw_ptr + len(body),
                                                  0, 0, 0, 0, 0x60000020)
        body += data
    return bytes(hdr).ljust(0x200, b"\0") + body + overlay


def scan(tmp_path: Path, data: bytes, name: str = "pkg.bin"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(src)
    return tree, {n.path.split(name + "/", 1)[1]: n for n in tree.nodes if n.kind != "dir" and name + "/" in n.path}


def content(tree, n) -> bytes:
    return tree.blob_path(n).read_bytes()


# ------------------------------------------------------------------------------------------ MSI
def test_decode_stream_names():
    assert decode_name(enc_name("!File")) == "!File"
    assert decode_name(enc_name("files.cab")) == "files.cab"
    assert decode_name("\x05SummaryInformation") == "\x05SummaryInformation"


def test_cfb_roundtrip():
    raw = make_cfb({"abc": b"x" * 1000, "def": b"y" * 5})
    cfb = Cfb(io.BytesIO(raw), 0, len(raw))
    got = {e.name: cfb.read_stream(e) for e in cfb.children(cfb.root)}
    assert got == {"abc": b"x" * 1000, "def": b"y" * 5}


def test_msi_files_named_by_install_path(tmp_path: Path):
    files = {"f_exe": ("widget.exe", b"MZ" + bytes(100)), "f_txt": ("readme.txt", b"hello msi\n")}
    tree, got = scan(tmp_path, make_msi(files), "acme.msi")
    assert tree.nodes[0].fmt == "msi"
    assert content(tree, got["Program Files (x86)/Acme Widget/readme.txt"]) == b"hello msi\n"
    assert "Program Files (x86)/Acme Widget/widget.exe" in got
    info = tree.nodes[0].meta["format_info"]
    assert info["msi_product_name"] == "Acme Widget 1.2" and info["msi_manufacturer"] == "Acme Corp"
    assert info["installer_version"] == "1.2.0.0"


def test_msi_external_cabinet_reported(tmp_path: Path):
    tree, got = scan(tmp_path, make_msi({"f1": ("a.dll", b"x" * 10)}, embed=False), "ext.msi")
    node = got["Program Files (x86)/Acme Widget/a.dll"]
    assert node.kind == "other"
    assert "files_missing" in "".join(tree.nodes[0].meta["format_info"]) or tree.nodes[0].meta["format_info"].get("msi_files_missing")


def test_msi_traversal_name_contained(tmp_path: Path):
    tree, got = scan(tmp_path, make_msi({"f1": ("..\\..\\evil.txt", b"bad")}), "evil.msi")
    assert all(".." not in n.path.split("/") for n in tree.nodes)
    assert any(p.endswith("evil.txt") for p in got)


@pytest.mark.parametrize("cut", [100, 700, 1200, 2500])
def test_msi_truncated_does_not_crash(tmp_path: Path, cut: int):
    raw = make_msi({"f1": ("a.txt", b"x" * 300)})
    tree, _ = scan(tmp_path, raw[:cut], "t.msi")
    assert tree.nodes


def test_cfb_loop_rejected():
    raw = bytearray(make_cfb({"abc": b"x" * 2000}))
    # point every FAT entry at sector 2: the chain of "abc" loops
    for i in range(3, 20):
        struct.pack_into("<I", raw, 512 + 4 * i, 2)
    cfb = Cfb(io.BytesIO(bytes(raw)), 0, len(raw))
    e = next(e for e in cfb.children(cfb.root) if e.name == "abc")
    with pytest.raises(CfbError):
        cfb.read_stream(e)


# ------------------------------------------------------------------------------------------ NSIS
def nsis_string(parts: list) -> bytes:
    out = b""
    for p in parts:
        if isinstance(p, int):  # variable index
            out += bytes([3, (p & 0x7F) | 0x80, ((p >> 7) & 0x7F) | 0x80])
        else:
            out += p.encode("cp1252")
    return out + b"\0"


def make_nsis(files: dict[str, bytes], solid: bool, algo: str = "deflate") -> bytes:
    strs = b"\0"
    offs = {}
    for name in list(files) + ["DisplayName", "Acme Setup", "DisplayVersion", "2.5"]:
        offs[name] = len(strs)
        strs += nsis_string([21, "\\" + name] if name in files else [name])
    def comp(b: bytes) -> bytes:
        if algo == "deflate":
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
            return c.compress(b) + c.flush()
        enc = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 23,
                                                                     "lc": 3, "lp": 0, "pb": 2}])
        return bytes([0x5D]) + struct.pack("<I", 1 << 23) + enc.compress(b) + enc.flush()

    entries = []
    pos = 0
    layout = {}
    for name, data in files.items():
        layout[name] = pos
        pos += 4 + (len(data) if solid else len(comp(data)))
        entries.append((20, 0, offs[name], layout[name], 0, 0, 0))
    entries.append((51, 0, 0, offs["DisplayName"], offs["Acme Setup"], 1, 0))
    entries.append((51, 0, 0, offs["DisplayVersion"], offs["2.5"], 1, 0))
    e_off = 300
    s_off = e_off + 28 * len(entries)
    blocks = [(0, 0)] * 8
    blocks[2] = (e_off, len(entries))
    blocks[3] = (s_off, 0)
    blocks[4] = (s_off + len(strs), 0)
    hdr = struct.pack("<I", 0) + b"".join(struct.pack("<II", *b) for b in blocks)
    hdr = hdr.ljust(e_off, b"\0") + b"".join(struct.pack("<7i", *e) for e in entries) + strs

    if solid:
        body = comp(struct.pack("<I", len(hdr)) + hdr + b"".join(struct.pack("<I", len(d)) + d for d in files.values()))
    else:
        hb = comp(hdr)
        body = struct.pack("<I", len(hb) | 0x80000000) + hb
        for d in files.values():
            fb = comp(d)
            body += struct.pack("<I", len(fb) | 0x80000000) + fb
    first = struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + struct.pack("<II", len(hdr), len(body) + 28)
    return make_pe(first + body)


@pytest.mark.parametrize("solid,algo", [(False, "deflate"), (True, "lzma"), (False, "lzma"), (True, "deflate")])
def test_nsis_files_and_product(tmp_path: Path, solid: bool, algo: str):
    files = {"a.txt": b"alpha\n" * 20, "lib.dll": b"MZ" + bytes(300)}
    tree, got = scan(tmp_path, make_nsis(files, solid, algo), "setup.exe")
    assert content(tree, got["a.txt"]) == files["a.txt"]
    assert content(tree, got["lib.dll"]) == files["lib.dll"]
    info = tree.nodes[0].meta["format_info"]
    assert info["installer_name"] == "Acme Setup" and info["installer_version"] == "2.5"
    assert info["nsis_solid"] == ("yes" if solid else "no")


def test_nsis_truncated_and_garbage(tmp_path: Path):
    raw = make_nsis({"a.txt": b"alpha\n" * 20}, True, "lzma")
    for cut in (len(raw) - 5, 0x420, 0x440):
        tree, _ = scan(tmp_path / str(cut), raw[:cut], "setup.exe")
        assert tree.nodes
    bad = bytearray(raw)
    bad[0x440:0x460] = b"\xff" * 0x20
    tree, _ = scan(tmp_path / "bad", bytes(bad), "setup.exe")
    assert tree.nodes


# ------------------------------------------------------------------------------------------ SFX
def test_sfx_zip_overlay(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("data/one.txt", b"one\n" * 50)
    tree, got = scan(tmp_path, make_pe(b";!@Install@!UTF-8!\nTitle=\"x\"\n;!@InstallEnd@!\n" + buf.getvalue()), "sfx.exe")
    assert any(p.endswith("data/one.txt") for p in got)
    assert "sfx_config.txt" in got


def test_pe_without_archive_overlay_is_untouched(tmp_path: Path):
    tree, got = scan(tmp_path, make_pe(b"\x00" * 300), "plain.exe")
    assert not got


def test_nonsense_overlay_text_not_claimed(tmp_path: Path):
    tree, got = scan(tmp_path, make_pe(b"Some random trailing bytes that mention PK but are no archive" * 3), "t.exe")
    assert not any(p.startswith("payload.") for p in got)


# ------------------------------------------------------------------------------------------ shell installers
def test_makeself_style(tmp_path: Path):
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w") as t:
        info = tarfile.TarInfo("app/run.sh")
        payload = b"echo hi\n"
        info.size = len(payload)
        t.addfile(info, io.BytesIO(payload))
    header = b'#!/bin/sh\nlabel="Acme installer"\nCOMPRESS="gzip"\nskip="6"\nexit 0\n'
    tree, got = scan(tmp_path, header + gzip.compress(tbuf.getvalue()), "acme.run")
    assert any(p.endswith("app/run.sh") for p in got)
    assert tree.nodes[0].meta["format_info"]["makeself_label"] == "Acme installer"


def test_plain_script_not_claimed(tmp_path: Path):
    tree, got = scan(tmp_path, b"#!/bin/sh\necho hello\n" * 10, "plain.sh")
    assert not got


def test_installshield_cab_reported(tmp_path: Path):
    tree, got = scan(tmp_path, b"ISc(" + struct.pack("<III", 0x01005000, 0, 0x100) + bytes(500), "data1.cab")
    assert tree.nodes[0].fmt == "installshield"
    assert got["members"].kind == "other"


def test_burn_bundle_containers(tmp_path: Path):
    cab0, cab1 = make_cab({"0": b'<BurnManifest><Arp DisplayName="Acme Suite" DisplayVersion="3.1" Publisher="Acme"/>'
                                 b'<MsiPackage Id="core.msi"/></BurnManifest>'}), make_cab({"x.txt": b"payload\n"})
    sec = struct.pack("<II", 0x00F14300, 2) + bytes(16) + struct.pack("<IIII", 0x1000, 0, 0, 0) + struct.pack(
        "<III", 1, 2, len(cab0)) + struct.pack("<I", len(cab1))
    pe = make_pe(b"", [(b".text", b"\x90" * 16), (b".wixburn", sec)])
    pe = pe[:0x1000] if len(pe) > 0x1000 else pe.ljust(0x1000, b"\0")
    tree, got = scan(tmp_path, pe + cab0 + cab1, "bundle.exe")
    info = tree.nodes[0].meta["format_info"]
    assert info["installer_name"] == "Acme Suite" and info["installer_version"] == "3.1"
    assert any(p.endswith("x.txt") for p in got)