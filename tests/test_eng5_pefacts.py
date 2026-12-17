"""Identification facts of UEFI modules (``handlers/eng5_pefacts.py``): machine, subsystem, debug path, read from the
image and stored as ``meta["pe_module"]`` of the firmware volume's members."""

from __future__ import annotations

import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.eng5_pefacts import module_facts
from test_uefi import ffs, pe_with_pdb, section, te_with_pdb, ui, volume

FIX = Path(__file__).parent / "fixtures" / "eng5"
DBG = "/build/edk2/Build/ArmVirtQemu-AARCH64/RELEASE_GCC5/AARCH64/OvmfPkg/Fdt/HighMemDxe/HighMemDxe/DEBUG/HighMemDxe.dll"


def test_real_pe_module_matches_pefile(tmp_path):
    # aavmf_pe.efi: HighMemDxe of Ubuntu's qemu-efi-aarch64 2024.02 (README). The same fields were compared with pefile
    # 2024.8.26 for all 99 PE modules of that image and all 127 of OVMF.fd: no difference.
    got = module_facts(FIX / "aavmf_pe.efi")
    assert got == {"format": "pe32+", "machine": "aarch64", "subsystem": 11, "entry_rva": 4120, "image_base": 0,
                   "image_size": 12288, "timestamp": 0, "dll": False, "sections": [".text", ".data"],
                   "pdb": DBG.replace("/build/edk2/", "/build/edk2-Y5IMbl/edk2-2024.02/"), "pdb_signature": 0,
                   "pdb_age": 0, "module_type": "efi-boot-service-driver"}


def test_real_te_module_reads_the_debug_path_through_its_sections():
    got = module_facts(FIX / "aavmf_te.te")
    assert got["format"] == "te" and got["machine"] == "aarch64" and got["module_type"] == "efi-boot-service-driver"
    assert got["entry_rva"] == 840 and got["image_base"] == 139264 and got["sections"] == [".text", ".data", ".reloc"]
    assert got["pdb"].endswith("/OvmfPkg/Tcg/Tcg2Config/Tcg2ConfigPei/DEBUG/Tcg2ConfigPei.dll")
    assert "image_size" not in got and "timestamp" not in got  # a TE keeps neither


def test_codeview_rsds_record_gives_path_guid_and_age():
    path = "c:\\bios\\Build\\AmiModulePkg\\Setup\\Setup\\DEBUG\\Setup.pdb"
    got = module_facts(_write(pe_with_pdb(path)))
    assert got["pdb"] == path and got["pdb_age"] == 1 and got["pdb_guid"] == "00000000-0000-0000-0000-000000000000"
    assert got["format"] == "pe32+" and got["machine"] == "x64" and got["module_type"] == "efi-application"
    assert got["dll"] is True and "signed" not in got  # the helper's characteristics word has the DLL bit
    te = module_facts(_write(te_with_pdb("/b/MdeModulePkg/Core/Pei/PeiMain/DEBUG/PeiCore.dll")))
    assert te["pdb"].endswith("PeiCore.dll") and te["pdb_age"] == 1 and te["module_type"] == "efi-boot-service-driver"


_N = [0]


def _write(data: bytes) -> Path:
    _N[0] += 1
    p = Path(__file__).parent / f"_pefacts_{_N[0]}.tmp"
    p.write_bytes(data)
    _TMP.append(p)
    return p


_TMP: list[Path] = []


def teardown_module(_m=None):
    for p in _TMP:
        p.unlink(missing_ok=True)


def test_members_of_a_firmware_volume_carry_the_facts(tmp_path):
    pe = (FIX / "aavmf_pe.efi").read_bytes()
    te = (FIX / "aavmf_te.te").read_bytes()
    fv = volume([ffs("AAAAAAAA-0000-0000-0000-000000000001", 0x07, ui("HighMemDxe") + section(0x10, pe)),
                 ffs("AAAAAAAA-0000-0000-0000-000000000002", 0x04, ui("Tcg2ConfigPei") + section(0x12, te)),
                 ffs("AAAAAAAA-0000-0000-0000-000000000003", 0x07, ui("Junk") + section(0x10, b"MZ" + bytes(300)))])
    img = tmp_path / "bios.bin"
    img.write_bytes(fv)
    tree = Extractor(tmp_path / "w", isolate=False).scan(img)
    by = {n.path.rsplit("/", 1)[-1]: n for n in tree.nodes if n.kind == "file"}
    assert by["HighMemDxe.efi"].meta["pe_module"]["pdb"].endswith("HighMemDxe.dll")
    assert by["Tcg2ConfigPei.te"].meta["pe_module"]["format"] == "te"
    assert "pe_module" not in by["Junk.efi"].meta  # not a readable PE: no facts, no error
    assert not tree.stats.errors


def test_damaged_images_give_nothing_and_never_raise():
    rnd = random.Random(11)
    good = [(FIX / "aavmf_pe.efi").read_bytes(), (FIX / "aavmf_te.te").read_bytes(), pe_with_pdb("a/b.pdb"),
            te_with_pdb("a/b.dll")]
    for base in good:
        for i in range(120):
            b = bytearray(base)
            for _ in range(rnd.randint(1, 8)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            cut = bytes(b[:rnd.randint(0, len(b))])
            r = module_facts(_write(cut))
            assert r is None or isinstance(r, dict)
    assert module_facts(_write(b"")) is None and module_facts(_write(b"MZ")) is None and module_facts(_write(b"VZ")) is None
    assert module_facts(Path(__file__).parent / "does-not-exist.efi") is None


def test_absurd_counts_and_offsets_are_refused():
    pe = bytearray(pe_with_pdb("x/y.pdb"))
    struct.pack_into("<H", pe, 0x46, 0xFFFF)          # section count
    assert module_facts(_write(bytes(pe))) is None
    pe = bytearray(pe_with_pdb("x/y.pdb"))
    struct.pack_into("<I", pe, 0x3C, 0xFFFFFFF0)      # PE header offset past the file
    assert module_facts(_write(bytes(pe))) is None
    pe = bytearray(pe_with_pdb("x/y.pdb"))
    struct.pack_into("<II", pe, 0x58 + 112 + 6 * 8, 0xFFFFFF00, 0xFFFFFFFF)  # debug directory outside the image
    got = module_facts(_write(bytes(pe)))
    assert got is not None and "pdb" not in got
    pe = bytearray(pe_with_pdb("x" * 5000))           # a path longer than the cap is not reported
    assert "pdb" not in module_facts(_write(bytes(pe)))
