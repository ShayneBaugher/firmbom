"""UEFI firmware volumes: FFS files, sections, LZMA / EFI / Tiano compression, nested volumes."""

from __future__ import annotations

import lzma
import random
import struct
import uuid
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.uefi import (GUID_LZMA, GUID_TIANO, NC, lzh_decompress, parse_sections)

FFS2 = "8C8CE578-8A3D-4F1C-9935-896185C32DD3"


# ------------------------------------------------------------ a small EFI/Tiano (LZH) encoder

class _Bits:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, value: int, nbits: int) -> None:
        for i in range(nbits - 1, -1, -1):
            self.acc = (self.acc << 1) | ((value >> i) & 1)
            self.n += 1
            if self.n == 8:
                self.out.append(self.acc)
                self.acc = self.n = 0

    def done(self) -> bytes:
        if self.n:
            self.out.append(self.acc << (8 - self.n))
        return bytes(self.out)


def _canonical(lengths: list[int]) -> dict[int, tuple[int, int]]:
    """Codes as the decoder's MakeTable assigns them: by length, then by symbol."""
    start = [0] * 18
    count = [0] * 17
    for ln in lengths:
        count[ln] += 1
    for i in range(1, 17):
        start[i + 1] = start[i] + (count[i] << (16 - i))
    codes = {}
    for sym, ln in enumerate(lengths):
        if ln:
            codes[sym] = (start[ln] >> (16 - ln), ln)
            start[ln] += 1 << (16 - ln)
    return codes


def _tokens(data: bytes, maxdist: int):
    i = 0
    while i < len(data):
        best = (0, 0)
        for d in range(1, min(i, maxdist) + 1):
            n = 0
            while n < 256 and i + n < len(data) and data[i + n] == data[i + n - d]:
                n += 1
            if n > best[0]:
                best = (n, d)
        if best[0] >= 3:
            yield ("m", best[0], best[1])
            i += best[0]
        else:
            yield ("l", data[i])
            i += 1


def lzh_compress(data: bytes, tiano: bool) -> bytes:
    pbit = 5 if tiano else 4
    toks = list(_tokens(data, 2048))
    w = _Bits()
    w.put(len(toks), 16)
    # T set: C lengths 8 and 9 are T symbols 10 and 11, one bit each
    w.put(12, 5)
    for k in range(3):
        w.put(0, 3)
    w.put(3, 2)  # three more zeros (indices 3..5)
    for ln in (0, 0, 0, 0, 1, 1):
        w.put(ln, 3)
    # C set: symbols 0 and 1 get 8 bits, the other 508 get 9 bits (a complete code)
    clen = [8, 8] + [9] * (NC - 2)
    w.put(NC, 9)
    for ln in clen:
        w.put(0 if ln == 8 else 1, 1)
    # P set: 16 positions of 4 bits (Tiano) or 14 of 4 bits + 1 of 3 bits (EFI, at most 15 symbols)
    plen = [4] * 16 if tiano else [3] + [4] * 14
    w.put(len(plen), pbit)
    for ln in plen:
        w.put(ln, 3)
    ccode, pcode = _canonical(clen), _canonical(plen)
    for t in toks:
        if t[0] == "l":
            w.put(*ccode[t[1]])
            continue
        _, n, d = t
        w.put(*ccode[n + 253])
        p = d - 1
        val = p if p < 2 else p.bit_length()
        w.put(*pcode[val])
        if val > 1:
            w.put(p - (1 << (val - 1)), val - 1)
    body = w.done()
    return struct.pack("<II", len(body), len(data)) + body


# ------------------------------------------------------------ volume builders

def _g(s: str) -> bytes:
    return uuid.UUID(s).bytes_le


def section(typ: int, body: bytes) -> bytes:
    raw = struct.pack("<I", (len(body) + 4) | typ << 24) + body
    return raw + b"\0" * (-len(raw) % 4)


def ui(name: str) -> bytes:
    return section(0x15, (name + "\0").encode("utf-16-le"))


def guided(guid: str, payload: bytes, attrs: int = 1) -> bytes:
    hdr_len = 4 + 16 + 4
    body = _g(guid) + struct.pack("<HH", hdr_len, attrs) + payload
    return section(0x02, body)


def lzma_alone(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_ALONE)[:5] + struct.pack("<Q", len(data)) + \
        lzma.compress(data, format=lzma.FORMAT_ALONE)[13:]


def ffs(guid: str, typ: int, body: bytes, erase: int = 0xFF) -> bytes:
    size = 24 + len(body)
    state = 0x07 if erase == 0 else (~0x07 & 0xFF)
    hdr = _g(guid) + struct.pack("<HBB", 0, typ, 0) + struct.pack("<I", size)[:3] + bytes([state])
    raw = hdr + body
    return raw + bytes([erase]) * (-len(raw) % 8)


def volume(files: list[bytes], erase: int = 0xFF, fs: str = FFS2) -> bytes:
    body = b"".join(files)
    hlen = 72
    length = hlen + len(body) + 64
    length += -length % 16
    attrs = 0x800 if erase == 0xFF else 0
    hdr = bytearray(bytes(16) + _g(fs) + struct.pack("<Q", length) + b"_FVH" + struct.pack("<IHHHBB", attrs, hlen, 0, 0, 0, 2))
    hdr += struct.pack("<II", length // 16, 16) + bytes(8)
    csum = (-sum(struct.unpack(f"<{hlen // 2}H", bytes(hdr)))) & 0xFFFF
    struct.pack_into("<H", hdr, 50, csum)
    return bytes(hdr) + body + bytes([erase]) * (length - hlen - len(body))


PE = b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0" + bytes(200)


def _scan(tmp_path: Path, blob: bytes):
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / "flash.bin"
    img.write_bytes(blob)
    tree = Extractor(tmp_path / "w").scan(img)
    return tree, {n.path.split("flash.bin/", 1)[-1]: n for n in tree.nodes if n.kind == "file"}


# ------------------------------------------------------------ tests

@pytest.mark.parametrize("tiano", [False, True])
def test_lzh_round_trip(tiano):
    r = random.Random(5)
    words = [b"Dxe", b"Pei", b"Smm", b"Driver", b"Protocol", b"\x00\x00", b"EFI_STATUS"]
    data = b"".join(r.choice(words) for _ in range(3000)) + bytes(r.getrandbits(8) for _ in range(500))
    assert lzh_decompress(lzh_compress(data, tiano), tiano=tiano) == data


def test_standard_compression_section_holding_tiano(tmp_path):
    secs = ui("VendorDxe") + section(0x10, PE * 2)
    body = section(0x01, struct.pack("<IB", len(secs), 1) + lzh_compress(secs, True))
    out = parse_sections(body)
    assert [s["type"] for s in out] == [0x15, 0x10] and out[1]["data"] == PE * 2


def test_volume_files_sections_and_nesting(tmp_path):
    driver_secs = ui("PciBusDxe") + section(0x14, struct.pack("<H", 7) + "1.2\0".encode("utf-16-le")) + section(0x10, PE)
    peim = ffs("11111111-2222-3333-4444-555555555555", 0x06, ui("PlatformPei") + section(0x12, b"VZ" + bytes(60)))
    dxe = ffs("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", 0x07, guided(GUID_LZMA, lzma_alone(driver_secs)))
    tiano = ffs("12345678-1234-1234-1234-123456789ABC", 0x07,
                guided(GUID_TIANO, lzh_compress(ui("TianoDxe") + section(0x10, PE * 3), True)))
    std = ffs("87654321-4321-4321-4321-CBA987654321", 0x09,
              section(0x01, struct.pack("<IB", len(ui("EfiApp") + section(0x10, PE)), 1)
                      + lzh_compress(ui("EfiApp") + section(0x10, PE), False)))
    raw = ffs("0F0F0F0F-0000-0000-0000-000000000001", 0x01, b"RAWDATA" * 10)
    inner = volume([ffs("99999999-9999-9999-9999-999999999999", 0x07, ui("InnerDxe") + section(0x10, PE))])
    nested = ffs("77777777-7777-7777-7777-777777777777", 0x0B, guided(GUID_LZMA, lzma_alone(section(0x17, inner))))
    pad = ffs("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", 0xF0, b"\xff" * 40)
    fv = volume([peim, dxe, pad, tiano, std, raw, nested])
    tree, files = _scan(tmp_path, b"\xff" * 4096 + fv + b"\xff" * 1000)
    names = sorted(files)
    assert any(p.endswith("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE PciBusDxe/PciBusDxe.efi") for p in names)
    assert any(p.endswith("PlatformPei/PlatformPei.te") for p in names)
    assert any(p.endswith("TianoDxe/TianoDxe.efi") for p in names)
    assert any(p.endswith("EfiApp/EfiApp.efi") for p in names)
    assert any(p.endswith("0F0F0F0F-0000-0000-0000-000000000001/raw.bin") for p in names)
    assert any(p.endswith("InnerDxe/InnerDxe.efi") for p in names), names  # nested volume unpacked
    pci = next(n for p, n in files.items() if p.endswith("PciBusDxe.efi"))
    assert pci.meta.get("uefi_name") == "PciBusDxe" and pci.meta.get("uefi_version") == "1.2"
    assert pci.meta.get("uefi_file_type") == "driver"
    assert tree.blob_path(pci).read_bytes() == PE
    assert not any("FFFFFFFF-FFFF" in p for p in names)  # pad files are skipped
    assert tree.stats.errors == []


def test_damaged_volumes_never_raise(tmp_path):
    secs = ui("X") + section(0x10, PE)
    fv = bytearray(volume([ffs("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", 0x07, guided(GUID_LZMA, lzma_alone(secs))),
                           ffs("12345678-1234-1234-1234-123456789ABC", 0x07,
                               guided(GUID_TIANO, lzh_compress(secs * 4, True)))]))
    r = random.Random(3)
    for i in range(30):
        bad = bytearray(fv)
        for _ in range(8):
            bad[r.randrange(56, len(bad))] = r.getrandbits(8)
        _scan(tmp_path / str(i), bytes(bad))
    for cut in (60, 100, 300):
        _scan(tmp_path / f"c{cut}", bytes(fv[:cut]))


def test_parse_sections_rejects_overrun():
    from firmbom.extract.handlers.uefi import UefiError
    with pytest.raises(UefiError):
        parse_sections(struct.pack("<I", 0x100 | 0x10 << 24) + b"short")


def pe_with_pdb(pdb: str) -> bytes:
    """Minimal PE32+ EFI image whose debug directory holds a CodeView (RSDS) record with ``pdb``."""
    f = bytearray(0x400)
    f[0:2] = b"MZ"
    struct.pack_into("<I", f, 0x3C, 0x40)
    f[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", f, 0x44, 0x8664, 1, 0, 0, 0, 240, 0x2022)
    opt = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 0, 0, 0x200, 0, 0, 0x1000, 0x1000, 0, 0x1000, 0x200,
                      0, 0, 0, 0, 0, 0, 0, 0x2000, 0x200, 0, 10, 0, 0, 0, 0, 0, 0, 16)
    dirs = bytearray(16 * 8)
    struct.pack_into("<II", dirs, 6 * 8, 0x1000, 28)
    f[0x58:0x58 + 240] = opt + dirs
    sec = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    f[0x148:0x148 + 40] = sec
    cv = b"RSDS" + bytes(16) + struct.pack("<I", 1) + pdb.encode() + b"\0"
    struct.pack_into("<IIHHIIII", f, 0x200, 0, 0, 0, 0, 2, len(cv), 0x101C, 0x21C)
    f[0x21C:0x21C + len(cv)] = cv
    return bytes(f)


def test_uefi_modules_attributed(tmp_path):
    from firmbom.scan import scan
    edk = pe_with_pdb("/build/Build/OvmfX64/RELEASE_GCC5/X64/MdeModulePkg/Bus/Pci/PciBusDxe/PciBusDxe/DEBUG/PciBusDxe.dll")
    ami = pe_with_pdb("c:\\bios\\Build\\AmiModulePkg\\Setup\\Setup\\DEBUG\\Setup.pdb")
    oem = pe_with_pdb("d:\\oem\\Build\\OemBoardPkg\\BoardInit\\BoardInit\\DEBUG\\BoardInit.pdb")
    fv = volume([ffs("AAAAAAAA-0000-0000-0000-000000000001", 0x07, ui("PciBusDxe") + section(0x10, edk)),
                 ffs("AAAAAAAA-0000-0000-0000-000000000002", 0x07, ui("Setup") + section(0x10, ami)),
                 ffs("AAAAAAAA-0000-0000-0000-000000000003", 0x07,
                     ui("BoardInit") + section(0x14, struct.pack("<H", 1) + "4.1\0".encode("utf-16-le"))
                     + section(0x10, oem))])
    img = tmp_path / "bios.bin"
    img.write_bytes(fv)
    res = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in res.components}
    assert by["edk2"].origin == "open-source" and "MdeModulePkg (1)" in by["edk2"].properties["firmbom:uefi_packages"]
    assert by["ami-aptio"].origin == "proprietary" and by["ami-aptio"].supplier == "American Megatrends"
    board = by["BoardInit"]
    assert board.version == "4.1" and board.properties["firmbom:uefi_guid"] == "AAAAAAAA-0000-0000-0000-000000000003"
    assert board.properties["firmbom:uefi_package"] == "OemBoardPkg"


def test_module_side_sections_follow_the_module(tmp_path):
    """Depex and raw sections belong to their FFS file's module; identical depex bytes in two modules (common:
    the same dependency expression) must not merge those modules."""
    from firmbom.scan import scan
    depex = section(0x13, b"\x02" + bytes(16) + b"\x08")  # same depex in every module
    edk = pe_with_pdb("/b/Build/OvmfX64/RELEASE_GCC5/X64/MdeModulePkg/Universal/PCD/Dxe/Pcd/DEBUG/PcdDxe.dll")
    oem_a = pe_with_pdb("d:\\oem\\Build\\OemPkg\\BoardA\\BoardA\\DEBUG\\BoardA.pdb")
    oem_b = pe_with_pdb("d:\\oem\\Build\\OemPkg\\BoardB\\BoardB\\DEBUG\\BoardB.pdb")
    fv = volume([ffs("AAAAAAAA-0000-0000-0000-000000000001", 0x07, ui("PcdDxe") + depex + section(0x10, edk)),
                 ffs("AAAAAAAA-0000-0000-0000-000000000002", 0x07, ui("BoardA") + depex + section(0x10, oem_a)
                     + section(0x19, b"RAWBLOB" * 8)),
                 ffs("AAAAAAAA-0000-0000-0000-000000000003", 0x07, ui("BoardB") + depex + section(0x10, oem_b))])
    img = tmp_path / "bios.bin"
    img.write_bytes(fv)
    res = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in res.components}
    assert set(by) >= {"edk2", "BoardA", "BoardB"}, sorted(by)
    assert not any(n in by for n in ("PcdDxe",)), sorted(by)
    assert len(by["BoardA"].files) == 3 and len(by["BoardB"].files) == 2, (by["BoardA"].files, by["BoardB"].files)
    assert all("PcdDxe" in f for f in by["edk2"].files if "AAAAAAAA-0000-0000-0000-000000000001" in f)


def te_with_pdb(pdb: str, stripped: int = 0x1C0) -> bytes:
    """Terse Executable whose debug directory (RVA shifted by StrippedSize - 40) holds an RSDS record."""
    delta = stripped - 40
    f = bytearray(0x200)
    cv = b"RSDS" + bytes(16) + struct.pack("<I", 1) + pdb.encode() + b"\0"
    dbg_off, cv_off = 0x60, 0x80
    struct.pack_into("<2sHBBHIIQIIII", f, 0, b"VZ", 0x8664, 1, 11, stripped, 0, 0, 0, 0, 0,
                     dbg_off + delta, 28)
    struct.pack_into("<IIHHIIII", f, dbg_off, 0, 0, 0, 0, 2, len(cv), cv_off + delta, cv_off)
    f[cv_off:cv_off + len(cv)] = cv
    return bytes(f)


def test_te_debug_path():
    from firmbom.analyze.detectors.uefi_modules import te_debug_path
    path = "/b/Build/OvmfX64/DEBUG_GCC5/X64/MdeModulePkg/Core/Pei/PeiMain/DEBUG/PeiCore.dll"
    assert te_debug_path(te_with_pdb(path)) == path
    assert te_debug_path(te_with_pdb(path, stripped=0x400)) == path
    assert te_debug_path(b"VZ" + bytes(60)) == ""
    assert te_debug_path(b"VZ" + b"\xff" * 200) == ""


def test_te_peim_owned_by_edk2(tmp_path):
    from firmbom.scan import scan
    te = te_with_pdb("/b/Build/OvmfX64/DEBUG_GCC5/X64/MdeModulePkg/Core/Pei/PeiMain/DEBUG/PeiCore.dll")
    fv = volume([ffs("52C05B14-0B98-496C-BC3B-04B50211D680", 0x04, ui("PeiCore") + section(0x12, te))])
    img = tmp_path / "pei.bin"
    img.write_bytes(fv)
    res = scan(img, tmp_path / "w", isolate=False)
    edk = next(c for c in res.components if c.name == "edk2")
    assert "MdeModulePkg (1)" in edk.properties["firmbom:uefi_packages"]
    assert "PeiCore" in edk.properties["firmbom:uefi_modules"]
