"""Installers, round 2: Wise, InstallShield cabinets, install4j, IzPack (inputs built in code)."""

from __future__ import annotations

import hashlib
import io
import struct
import zipfile
import zlib
from pathlib import Path

import pytest
from test_installers import content, make_pe, scan

from firmbom.extract.handlers import installshield as ish
from firmbom.extract.handlers import izpack as izp
from firmbom.extract.handlers import wise as wise_mod

FIX = Path(__file__).parent / "fixtures" / "installers2"


def deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


# ------------------------------------------------------------------------------------------------ Wise
def zip_local(name: str, data: bytes, flags: int = 0x8000, method: int = 8, key: int = 0) -> tuple[bytes, bytes]:
    comp = deflate(data) if method == 8 else data
    crc = zlib.crc32(data) & 0xFFFFFFFF
    nm = name.encode()
    hdr = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 0x14, flags, method, 0x7E24, 0x327F, crc, len(comp), len(data),
                      len(nm), 0) + nm
    return hdr + comp, (hdr[:30])


def make_wise(files: list[tuple[str, str, bytes]], script: bool = True, cd: bool = True, title: str = "Acme Setup",
              ver: str = "1.2.3") -> bytes:
    """A Wise-style overlay: header, bitmap, script, runtime DLL, files (dest, leaf name, data), central directory."""
    head = b"\x00\x2a\x2d\x01\x04\x00\x00\x00" + bytes(8)
    items: list[tuple[str, bytes, bytes]] = []  # (cd name, local bytes, data)

    def add(name_local: str, name_cd: str, data: bytes):
        blob, _h = zip_local(name_local, data)
        items.append((name_cd, blob, data))

    add("", "", b"(\x00\x00\x00" + bytes(100))  # a dialog bitmap
    script_slot = len(items)
    if script:
        add("", "", b"")  # placeholder, replaced below
    add("WISE0001.DLL", "WISE0001.DLL", b"MZ" + bytes(300))
    first_file = len(items)
    for dest, leaf, data in files:
        add(leaf, leaf, data)
    # lay the items out to know the offsets relative to the first installed file
    pos = 0
    offs = []
    for _n, blob, _d in items:
        offs.append(pos)
        pos += len(blob)
    if script:
        base = offs[first_file]
        recs = b""
        for (dest, leaf, data), idx in zip(files, range(first_file, len(items))):
            blob = items[idx][1]
            start = offs[idx] - base
            recs += (b"\x00\x00\x80\x00" + struct.pack("<IIIII", start, start + len(blob), 0x8DF0327E, len(data), 0)
                     + bytes(16) + struct.pack("<I", zlib.crc32(data) & 0xFFFFFFFF) + dest.encode() + b"\0\0\0")
        body = (b"%MAINDIR%\\INSTALL.LOG\0MS Sans Serif\0\x08\0\0\0U.S. English\0" + title.encode() + b"\0"
                + b"error text\0APPTITLE\x7fAcme %VER%\0\t\t\0f16\0\0\0" + b"0\x7fVER\x7f" + ver.encode() + b"\0" + recs)
        blob, _h = zip_local("", body)
        items[script_slot] = ("", blob, body)
    out = bytearray(head)
    ofs = []
    for _n, blob, _d in items:
        ofs.append(len(out))
        out += blob
    if cd:
        cd_start = len(out)
        cdb = b""
        for (name, blob, data), o in zip(items, ofs):
            if not name:
                continue
            nm = name.encode()
            cdb += struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 0x14, 0x14, 0, 8, 0x7E24, 0x327F,
                               zlib.crc32(data) & 0xFFFFFFFF, len(blob) - 30 - len(nm), len(data), len(nm), 0, 0, 0, 0, 0, o) + nm
        out += cdb
        n = sum(1 for it in items if it[0])
        out += struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, n, n, len(cdb), cd_start, 0)
    return bytes(out)


def wise_exe(files, **kw) -> bytes:
    return make_pe(make_wise(files, **kw), [(b".text", b"WiseMain\0Wise0132.dll".ljust(512, b"\0"))])


FILES = [("%MAINDIR%\\bin\\tool.exe", "TOOL.EXE", b"MZ" + b"tool" * 50),
         ("%MAINDIR%\\doc\\readme.txt", "README.TXT", b"read me\n" * 20),
         ("%WIN%\\acme.ini", "FILE0003.DAT", b"[acme]\nx=1\n")]


def test_wise_files_named_from_script(tmp_path: Path):
    tree, got = scan(tmp_path, wise_exe(FILES), "setup.exe")
    assert content(tree, got["$MAINDIR/bin/tool.exe"]).startswith(b"MZ")
    assert content(tree, got["$MAINDIR/doc/readme.txt"]) == b"read me\n" * 20
    assert content(tree, got["$WIN/acme.ini"]) == b"[acme]\nx=1\n"
    assert "_wise/WISE0001.DLL" in got and "_wise/WiseScript.bin" in got
    info = tree.nodes[0].meta["format_info"]
    assert info["installer_format"] == "wise"
    assert info["installer_name"] == "Acme" and info["installer_version"] == "1.2.3"
    assert info["wise_named_by_script"] == 3


def test_wise_without_script_keeps_stored_names_and_reports(tmp_path: Path):
    tree, got = scan(tmp_path, wise_exe(FILES, script=False), "setup.exe")
    assert content(tree, got["_wise/TOOL.EXE"]).startswith(b"MZ")
    assert got["_wise/script"].kind == "other"
    assert tree.nodes[0].meta["format_info"]["wise_script"] == "not found"


def test_wise_without_central_directory(tmp_path: Path):
    tree, got = scan(tmp_path, wise_exe(FILES, cd=False), "setup.exe")
    assert "$MAINDIR/doc/readme.txt" in got


def test_wise_truncated_does_not_crash(tmp_path: Path):
    data = wise_exe(FILES)
    for cut in (len(data) - 300, len(data) - 60, 1200):
        scan(tmp_path / str(cut), data[:cut], "setup.exe")


def test_wise_traversal_destination_contained(tmp_path: Path):
    tree, got = scan(tmp_path, wise_exe([("%MAINDIR%\\..\\..\\evil.dll", "EVIL.DLL", b"x" * 40)]), "setup.exe")
    assert not any(".." in p.split("/") for p in got) and any(p.endswith("evil.dll") for p in got)


def test_wise_script_matching_unit():
    data = make_wise(FILES)
    import io as _io
    f = _io.BytesIO(make_pe(data))
    size = len(f.getvalue())
    w = wise_mod.find_wise(f, size)
    recs = wise_mod.walk_local(f, w["first"], size)
    assert len(recs) == 6 and recs[2].name == "WISE0001.DLL"


# ------------------------------------------------------------------------------------- InstallShield
def _is_version_word(major: int) -> int:
    if major >= 17:
        return 0x04000000 | (major * 100)
    return 0x01000000 | (major << 12)


def make_isc(files: list[tuple[str, str, str, bytes]], major: int = 6, compress: bool = True, obfuscate: bool = False,
             header_only: bool = False, old_chunks: bool = False) -> bytes:
    """A single ``data1.cab`` holding its own descriptor: files are (group, directory, name, data)."""
    utf16 = major >= 17

    def s(text: str) -> bytes:
        return text.encode("utf-16-le") + b"\0\0" if utf16 else text.encode("latin-1") + b"\0"

    vol_size = 40 if major <= 5 else 64
    data_start = 20 + vol_size
    stored: list[tuple[bytes, int]] = []  # (bytes on disk, flags)
    for _g, _d, _n, data in files:
        flags = 0
        if compress:
            flags |= ish.FILE_COMPRESSED
            if old_chunks:
                raw = b"".join(deflate_sync(data[i:i + 4096]) + ish.END_OF_CHUNK for i in range(0, max(len(data), 1), 4096))
            else:
                raw = b"".join(struct.pack("<H", len(c)) + c for c in (deflate(data[i:i + 5000]) for i in range(0, max(len(data), 1), 5000)))
        else:
            raw = data
        if obfuscate:
            flags |= ish.FILE_OBFUSCATED
            raw = bytes((((((b + (i % 0x47)) & 0xFF) << 2) | (((b + (i % 0x47)) & 0xFF) >> 6)) & 0xFF) ^ 0xD5
                        for i, b in enumerate(raw))
        stored.append((raw, flags))
    data_blob = b""
    offsets = []
    for raw, _fl in stored:
        offsets.append(data_start + len(data_blob))
        data_blob += raw
    dirs = sorted({d for _g, d, _n, _x in files})
    groups = sorted({g for g, _d, _n, _x in files})
    # descriptor
    buf = bytearray(0x276)

    def add(b: bytes) -> int:
        off = len(buf)
        buf.extend(b)
        return off

    gname_off = {g: add(s(g)) for g in groups}
    skip = 0x48 if major <= 5 else 0x12
    # files are in group order: reorder so that each group is a contiguous index range
    order = sorted(range(len(files)), key=lambda i: files[i][0])
    ranges: dict[str, list[int]] = {}
    for new, old in enumerate(order):
        ranges.setdefault(files[old][0], []).append(new)
    gdesc = {}
    for g in groups:
        r = ranges[g]
        gdesc[g] = add(struct.pack("<I", gname_off[g]) + bytes(skip) + struct.pack("<ii", r[0], r[-1]))
    nodes_at = len(buf)
    for k, g in enumerate(groups):
        add(struct.pack("<III", gname_off[g], gdesc[g], nodes_at + 12 * (k + 1) if k + 1 < len(groups) else 0))
    struct.pack_into("<I", buf, 0x3E, nodes_at)
    fto = len(buf)
    n_ent = len(dirs) + len(files)
    add(bytes(4 * n_ent))
    dir_off = [add(s(d)) - fto for d in dirs]
    name_off = [add(s(files[old][2])) - fto for old in order]
    fds: list[int] = []
    fto2 = 0
    if major <= 5:
        for new, old in enumerate(order):
            raw, fl = stored[old]
            rec = struct.pack("<IHHH", name_off[new], dirs.index(files[old][1]), 0, fl)
            rec += struct.pack("<II", len(files[old][3]), len(raw)) + bytes(0x14)
            rec += struct.pack("<I", 0x7000 if header_only else offsets[old])
            if major == 5:
                rec += hashlib.md5(files[old][3]).digest()
            fds.append(add(rec) - fto)
    else:
        fto2 = len(buf) - fto
        for new, old in enumerate(order):
            raw, fl = stored[old]
            rec = struct.pack("<HQQQ", fl, len(files[old][3]), len(raw), 0x7000 if header_only else offsets[old])
            rec += hashlib.md5(files[old][3]).digest() + bytes(16)
            rec += struct.pack("<IH", name_off[new], dirs.index(files[old][1])) + bytes(0xC) + struct.pack("<IIBH", 0, 0, 0, 1)
            assert len(rec) == 0x57, len(rec)
            add(rec)
    table = [0] * n_ent
    for i, o in enumerate(dir_off):
        table[i] = o
    for new in range(len(files)):
        table[len(dirs) + new] = fds[new] if major <= 5 else name_off[new]
    struct.pack_into(f"<{n_ent}I", buf, fto, *table)
    fts = len(buf) - fto
    struct.pack_into("<I", buf, 0xC, fto)
    struct.pack_into("<I", buf, 0x14, fts)
    struct.pack_into("<I", buf, 0x18, fts)
    struct.pack_into("<I", buf, 0x1C, len(dirs))
    struct.pack_into("<I", buf, 0x28, len(files))
    struct.pack_into("<I", buf, 0x2C, fto2)
    desc_off = 20 + vol_size + (0 if header_only else len(data_blob))
    common = b"ISc(" + struct.pack("<IIII", _is_version_word(major), 0, desc_off, len(buf))
    if major <= 5:
        vol = struct.pack("<10I", 20 + vol_size, 0, 0, len(files) - 1, 0, 0, 0, 0, 0, 0)
    else:
        vol = struct.pack("<16I", 20 + vol_size, 0, 0, len(files) - 1, *([0] * 12))
    return common + vol + (b"" if header_only else data_blob) + bytes(buf)


def deflate_sync(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush(zlib.Z_SYNC_FLUSH)[:-4]


IS_FILES = [("Program_Files", "bin", "setup.exe", b"MZ" + b"stuff" * 400),
            ("Program_Files", "bin\\sub", "lib.dll", bytes(range(256)) * 40),
            ("Support", "", "readme.txt", b"hello installshield\n" * 30)]


@pytest.mark.parametrize("major", [5, 6, 7, 12, 17])
def test_installshield_cab_extracts(tmp_path: Path, major: int):
    tree, got = scan(tmp_path, make_isc(IS_FILES, major=major), "data1.cab")
    assert tree.nodes[0].fmt == "installshield"
    assert content(tree, got["Program_Files/bin/setup.exe"]).startswith(b"MZ")
    assert content(tree, got["Program_Files/bin/sub/lib.dll"]) == bytes(range(256)) * 40
    assert content(tree, got["Support/readme.txt"]) == b"hello installshield\n" * 30
    assert tree.nodes[0].meta["format_info"]["installshield_major"] == major


def test_installshield_obfuscated_and_stored(tmp_path: Path):
    tree, got = scan(tmp_path, make_isc(IS_FILES, major=6, obfuscate=True), "data1.cab")
    assert content(tree, got["Support/readme.txt"]) == b"hello installshield\n" * 30
    tree, got = scan(tmp_path / "b", make_isc(IS_FILES, major=7, compress=False), "data1.cab")
    assert content(tree, got["Program_Files/bin/sub/lib.dll"]) == bytes(range(256)) * 40


def test_installshield_old_chunk_layout(tmp_path: Path):
    tree, got = scan(tmp_path, make_isc(IS_FILES, major=5, old_chunks=True), "data1.cab")
    assert content(tree, got["Program_Files/bin/setup.exe"]).startswith(b"MZ")


def test_installshield_header_only_lists_names_as_unread(tmp_path: Path):
    tree, got = scan(tmp_path, make_isc(IS_FILES, major=6, header_only=True), "data1.hdr")
    assert got["Program_Files/bin/setup.exe"].kind == "other"
    assert got["Support/readme.txt"].kind == "other"


def test_installshield_md5_mismatch_reported(tmp_path: Path):
    data = bytearray(make_isc(IS_FILES, major=6, compress=False))
    i = data.find(b"hello installshield")
    data[i] ^= 0x20
    tree, got = scan(tmp_path, bytes(data), "data1.cab")
    assert got["Support/readme.txt"].kind == "other"
    assert content(tree, got["Program_Files/bin/setup.exe"]).startswith(b"MZ")


@pytest.mark.parametrize("cut", [60, 200, 700, -50, -400])
def test_installshield_truncated_does_not_crash(tmp_path: Path, cut: int):
    data = make_isc(IS_FILES, major=6)
    scan(tmp_path, data[:cut] if cut > 0 else data[:cut], "data1.cab")


def test_installshield_hostile_counts(tmp_path: Path):
    data = bytearray(make_isc(IS_FILES, major=6))
    desc = struct.unpack_from("<I", data, 12)[0]
    struct.pack_into("<I", data, desc + 0x28, 0x7FFFFFFF)
    tree, got = scan(tmp_path, bytes(data), "data1.cab")
    assert tree.nodes[0].fmt == "installshield"
    assert got["members"].kind == "other"


def test_installshield_traversal_name_contained(tmp_path: Path):
    files = [("g", "..\\..", "evil.txt", b"x" * 50)]
    tree, got = scan(tmp_path, make_isc(files, major=6), "data1.cab")
    assert not any(".." in p.split("/") for p in got)


# ------------------------------------------------------------------------------------------- install4j
def make_install4j_exe(app: str = "Acme Tool 3.2.1", key: int = 0x88, external: bool = True, bad_key: bool = False) -> bytes:
    def tlv(i: int, v: bytes) -> bytes:
        return struct.pack("<II", i, len(v)) + v
    recs = [(0x65, app.encode()), (0x66, b"1")] + [(0x70 + k, b"0") for k in range(12)]
    recs += [(0x7A, b"com.install4j.runtime.installer.Installer"), (0x7D3, b"i4jruntime.jar;i4jparams.conf;")]
    block = struct.pack("<IIIII", 0xE813D5, 1, 0x11223344, 0x55667788, 0) + struct.pack("<I", len(recs) + 3)
    block += b"".join(tlv(i, v) for i, v in recs) + struct.pack("<II", 0x7FFFFFFF, 99999999) + b"\0" * 8
    members = [("i4jparams.conf", b"conf=1\n" * 20), ("app/lib/app.jar", b"PK-not-really" * 30), ("dir/", b"")]
    xor = bytearray()
    for name, data in members:
        blob, _h = zip_local(name, data, flags=0x800)
        xor += blob
    stream = bytes(b ^ key for b in xor)
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(".i4j_external_1/readme.txt", b"external file\n" * 10)
    overlay = block + stream + (b"\0" * 16) + (zbuf.getvalue() if external else b"")
    sec = (b"install4j launcher " + b"\0").ljust(512, b"\0")
    return make_pe(overlay, [(b".text", sec)])


def test_install4j_params_xor_members_and_zip(tmp_path: Path):
    tree, got = scan(tmp_path, make_install4j_exe(), "setup.exe")
    info = tree.nodes[0].meta["format_info"]
    assert info["installer_format"] == "install4j"
    assert info["installer_name"] == "Acme Tool" and info["installer_version"] == "3.2.1"
    assert content(tree, got["install4j/data/i4jparams.conf"]) == b"conf=1\n" * 20
    assert content(tree, got["install4j/data/app/lib/app.jar"]) == b"PK-not-really" * 30
    assert any(p.endswith(".i4j_external_1/readme.txt") for p in got)


def test_install4j_other_xor_key(tmp_path: Path):
    tree, got = scan(tmp_path, make_install4j_exe(key=0x5A), "setup.exe")
    assert "install4j/data/i4jparams.conf" in got


def test_install4j_truncated_does_not_crash(tmp_path: Path):
    data = make_install4j_exe()
    for cut in (len(data) - 40, len(data) - 300, 0x200 + 200, 0x200 + 80):
        scan(tmp_path / str(cut), data[:cut], "setup.exe")


def test_pe_with_install4j_text_but_no_params_not_claimed(tmp_path: Path):
    pe = make_pe(b"x" * 5000, [(b".text", b"install4j launcher".ljust(512, b"\0"))])
    tree, got = scan(tmp_path, pe, "other.exe")
    assert not got


# --------------------------------------------------------------------------------------------- IzPack
class JW:
    """A tiny Java serialization writer (every class descriptor written in full, no back references)."""

    def __init__(self):
        self.b = bytearray(b"\xac\xed\x00\x05")

    def utf(self, s: str):
        e = s.encode()
        self.b += struct.pack(">H", len(e)) + e

    def string(self, s):
        if s is None:
            self.b += b"\x70"
        else:
            self.b += b"\x74"
            self.utf(s)

    def classdesc(self, name: str, fields: list[tuple[str, str]], flags: int = 0x02):
        self.b += b"\x72"
        self.utf(name)
        self.b += bytes(8) + bytes([flags]) + struct.pack(">H", len(fields))
        for t, n in fields:
            self.b += t.encode()
            self.utf(n)
            if t in "L[":
                self.string("Ljava/lang/Object;")
        self.b += b"\x78\x70"

    def obj_head(self, name, fields, flags=0x02):
        self.b += b"\x73"
        self.classdesc(name, fields, flags)


def izpack_info(name="Demo App", version="9.1", compression="default") -> bytes:
    w = JW()
    w.obj_head("com.izforge.izpack.api.data.Info", [("L", "appName"), ("L", "appURL"), ("L", "appVersion"),
                                                      ("L", "compressionFormat")])
    for v in (name, "http://example.org/", version, compression):
        w.string(v)
    return bytes(w.b)


def izpack_packs_info(packs: dict[str, list[tuple[str, int, int]]]) -> bytes:
    w = JW()
    w.b += b"\x73"
    w.classdesc("java.util.ArrayList", [("I", "size")], 0x03)
    w.b += struct.pack(">I", len(packs))
    w.b += b"\x77\x04" + struct.pack(">I", len(packs))
    for pname, files in packs.items():
        w.obj_head("com.izforge.izpack.api.data.PackInfo", [("L", "files"), ("L", "pack")])
        # files: a HashMap with (key, PackFile) pairs
        w.b += b"\x73"
        w.classdesc("java.util.HashMap", [("F", "loadFactor"), ("I", "threshold")], 0x03)
        w.b += struct.pack(">fI", 0.75, 12)
        w.b += b"\x77\x08" + struct.pack(">II", 16, len(files))
        for target, size, off in files:
            w.string(target)
            w.obj_head("com.izforge.izpack.api.data.PackFile",
                       [("Z", "isDirectory"), ("J", "length"), ("Z", "pack200Jar"), ("J", "size"), ("J", "streamOffset"),
                        ("L", "linkedPackFile"), ("L", "relativePath"), ("L", "targetPath")])
            is_dir = size < 0
            w.b += bytes([1 if is_dir else 0]) + struct.pack(">Q", max(size, 0)) + b"\x00" + struct.pack(
                ">QQ", max(size, 0), (1 << 64) - 1 if is_dir else off)
            w.b += b"\x70"
            w.string(target.split("/", 1)[-1])
            w.string("${INSTALL_PATH}/" + target)
        w.b += b"\x78"
        w.obj_head("com.izforge.izpack.api.data.Pack", [("L", "name")])
        w.string(pname)
    w.b += b"\x78"
    return bytes(w.b)


def make_izpack_jar(packs: dict[str, list[tuple[str, bytes]]], compression: str = "default") -> bytes:
    streams = {}
    meta = {}
    for pname, files in packs.items():
        stream = b""
        entries = []
        for target, data in files:
            if data is None:
                entries.append((target, -1, 0))
                continue
            entries.append((target, len(data), len(stream)))
            stream += data
        if compression == "deflate":
            stream = zlib.compress(stream)
        streams[pname] = stream
        meta[pname] = entries
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nCreated-By: 5.2.7-abc (IzPack)\r\n"
                   "Main-Class: com.izforge.izpack.installer.bootstrap.Installer\r\n\r\n")
        z.writestr("com/izforge/izpack/installer/bootstrap/Installer.class", b"\xca\xfe\xba\xbe" + bytes(40))
        z.writestr("resources/info", izpack_info(compression=compression))
        z.writestr("resources/packs.info", izpack_packs_info(meta))
        for pname, stream in streams.items():
            z.writestr(f"resources/packs/pack-{pname}", stream)
    return buf.getvalue()


def test_izpack_info_real_fixture():
    got = izp.read_info((FIX / "izpack-5.2.7-info.bin").read_bytes())
    assert got["appName"] == "IzPack" and got["appVersion"] == "5.2.7" and got["appURL"] == "http://izpack.org/"


def test_izpack_packs_expanded(tmp_path: Path):
    jar = make_izpack_jar({"Core": [("bin", None), ("bin/run.sh", b"#!/bin/sh\necho hi\n"), ("lib/a.jar", b"PK" + b"z" * 90)],
                           "Docs": [("doc/manual.txt", b"manual text\n" * 5)]})
    tree, got = scan(tmp_path, jar, "install.jar")
    assert content(tree, got["izpack/Core/bin/run.sh"]) == b"#!/bin/sh\necho hi\n"
    assert content(tree, got["izpack/Core/lib/a.jar"]).startswith(b"PK")
    assert content(tree, got["izpack/Docs/doc/manual.txt"]) == b"manual text\n" * 5
    assert "resources/packs/pack-Core" not in got  # replaced by its files
    info = tree.nodes[0].meta["format_info"]
    assert info["installer_name"] == "Demo App" and info["installer_version"] == "9.1"
    assert info["izpack_version"] == "5.2.7-abc" and info["installer_format"] == "izpack"


def test_izpack_deflate_compressed_pack(tmp_path: Path):
    jar = make_izpack_jar({"Core": [("bin/a.txt", b"alpha " * 50), ("bin/b.txt", b"beta " * 70)]}, compression="deflate")
    tree, got = scan(tmp_path, jar, "install.jar")
    assert content(tree, got["izpack/Core/bin/b.txt"]) == b"beta " * 70
    assert content(tree, got["izpack/Core/bin/a.txt"]) == b"alpha " * 50


def test_izpack_garbage_packs_info_keeps_streams(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("resources/info", izpack_info())
        z.writestr("resources/packs.info", b"\xac\xed\x00\x05sr\x00\x05junk")
        z.writestr("resources/packs/pack-Core", b"data" * 20)
        z.writestr("com/izforge/izpack/Foo.class", b"x")
    tree, got = scan(tmp_path, buf.getvalue(), "i.jar")
    assert "resources/packs/pack-Core" in got and got["izpack/packs-unread"].kind == "other"


def test_plain_jar_not_izpack(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n")
        z.writestr("a/B.class", b"x")
    tree, got = scan(tmp_path, buf.getvalue(), "p.jar")
    assert "izpack_version" not in (tree.nodes[0].meta.get("format_info") or {})


def test_java_serialization_reader_rejects_garbage():
    for blob in (b"", b"\xac\xed\x00\x05", b"\xac\xed\x00\x05\x73\x72\xff\xff", b"\xac\xed\x00\x05" + b"\x73" * 200):
        with pytest.raises((izp.JavaSerError, struct.error, IndexError)):
            izp.JavaSerReader(blob).read_stream()



# ------------------------------------------------------------------------------- InstallShield setup.exe
def is_launcher(overlay: bytes) -> bytes:
    return make_pe(overlay, [(b".text", "InstallShield Setup Launcher".encode("utf-16-le").ljust(512, b"\0"))])


def test_installshield_setup_carves_msi_and_cab(tmp_path: Path):
    from test_installers import make_cab, make_msi
    msi = make_msi({"F1": ("a.txt", b"alpha\n" * 30)}, embed=False)
    import hashlib as _h
    cab = make_cab({"data.bin": b"".join(_h.sha256(bytes([i])).digest() for i in range(40))})
    tree, got = scan(tmp_path, is_launcher(b"\0" * 300 + msi + b"\0" * 40 + cab), "setup.exe")
    kinds = sorted(p for p in got if p.startswith("stream_") and "/" not in p)
    assert kinds == ["stream_000.msi", "stream_001.cab"]
    assert any(p.endswith("data.bin") for p in got)
    assert tree.nodes[0].meta["format_info"]["installer_format"] == "installshield-setup"


def test_installshield_setup_unknown_stream_reported(tmp_path: Path):
    tree, got = scan(tmp_path, is_launcher(bytes(range(256)) * 40), "setup.exe")
    assert got["stream"].kind == "other"


def test_launcher_without_installshield_marker_untouched(tmp_path: Path):
    from test_installers import make_cab
    pe = make_pe(b"\0" * 100 + make_cab({"x": b"y" * 600}), [(b".text", b"\x90" * 512)])
    tree, got = scan(tmp_path, pe, "other.exe")
    assert "stream_000.cab" not in got
