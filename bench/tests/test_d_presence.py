"""Unit tests for corpus D presence (bench/corpora/_d_presence.py), the prebuilt-archive reader (_d_prebuilt.py) and the
presence-aware matching (bench/scorers/_d_match.py). Invented names and tiny synthetic inputs only."""

import json
import struct
import sys
from pathlib import Path

import pytest

from bench.corpora import _d_presence as pres
from bench.scorers._d_match import match_components

BENCH_CORPORA = Path(pres.BENCH) / "corpora"
sys.path.insert(0, str(BENCH_CORPORA))
import _d_prebuilt as pb  # noqa: E402  (the container-side reader; standard library only)


# ---------------------------------------------------------------- synthetic ELF and ar builders

def _elf64_object(defined_funcs: list[str], undefined: list[str] = (), infos: dict[str, int] | None = None,
                  absolute: list[str] = ()) -> bytes:
    """A minimal little-endian ELF64 relocatable with a .symtab (global FUNC defined symbols, undefined ones and
    absolute ones)."""
    strtab = b"\x00"
    names = {}
    for n in list(defined_funcs) + list(undefined) + list(absolute):
        names[n] = len(strtab)
        strtab += n.encode() + b"\x00"
    syms = b"\x00" * 24  # null symbol
    infos = infos or {}
    for n in absolute:  # SHN_ABS = 0xfff1: an address given by a linker script (a ROM function)
        syms += struct.pack("<IBBHQQ", names[n], 0x12, 0, 0xFFF1, 0x40001000, 0)
    for n in defined_funcs:  # st_name, st_info (GLOBAL FUNC = 0x12), st_other, st_shndx (1 = a section), value, size
        syms += struct.pack("<IBBHQQ", names[n], infos.get(n, 0x12), 0, 1, 0, 0)
    for n in undefined:  # SHN_UNDEF = 0
        syms += struct.pack("<IBBHQQ", names[n], 0x12, 0, 0, 0, 0)
    shstr = b"\x00.symtab\x00.strtab\x00.shstrtab\x00"  # .symtab at 1, .strtab at 9, .shstrtab at 17
    off_syms = 64
    off_str = off_syms + len(syms)
    off_shstr = off_str + len(strtab)
    shoff = off_shstr + len(shstr)
    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8  # 64-bit, little-endian, version 1
    # e_type REL, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum,
    # e_shentsize, e_shnum, e_shstrndx
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 4, 3)
    sh = b"\x00" * 64  # null section header
    # name, type, flags, addr, offset, size, link, info, addralign, entsize
    sh += struct.pack("<IIQQQQIIQQ", 1, 2, 0, 0, off_syms, len(syms), 2, 1, 8, 24)  # .symtab (type 2), link .strtab
    sh += struct.pack("<IIQQQQIIQQ", 9, 3, 0, 0, off_str, len(strtab), 0, 0, 1, 0)  # .strtab
    sh += struct.pack("<IIQQQQIIQQ", 17, 3, 0, 0, off_shstr, len(shstr), 0, 0, 1, 0)  # .shstrtab
    return bytes(ehdr) + syms + strtab + shstr + sh


def _ar(members: dict[str, bytes]) -> bytes:
    """A GNU-style ar archive with short member names (no long-name table needed)."""
    out = b"!<arch>\n"
    for name, data in members.items():
        hdr = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode()
        out += hdr + data + (b"\n" if len(data) % 2 else b"")
    return out


def test_elf_reader_keeps_global_func_and_object_only(tmp_path):
    # GLOBAL FUNC 0x12, GLOBAL OBJECT 0x11, WEAK FUNC 0x22, LOCAL FUNC 0x02
    obj = _elf64_object(["acme_init", "acme_table", "acme_weak", "acme_local", "acme_tick"],
                        undefined=["libc_write"],
                        infos={"acme_table": 0x11, "acme_weak": 0x22, "acme_local": 0x02})
    arch = tmp_path / "libacme.a"
    arch.write_bytes(_ar({"acme.o": obj}))
    assert pb.archive_functions(arch) == ["acme_init", "acme_table", "acme_tick"]


def test_zip_collector_reads_components_archives_only(tmp_path, monkeypatch):
    import hashlib
    import zipfile

    zpath = tmp_path / "acme-release.zip"
    lib = _ar({"acme.o": _elf64_object(["acme_start", "acme_stop"], undefined=["libc_write"])})
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("esp-idf-v9.9.9/components/acme/lib/libacme.a", lib)
        zf.writestr("esp-idf-v9.9.9/components/acme/src/x.c", "int x;")
        zf.writestr("esp-idf-v9.9.9/docs/outside.a", lib)  # not under components/: ignored
        zf.writestr("esp-idf-v9.9.9/components/../../escape.a", lib)  # odd member name: refused
    monkeypatch.setattr(pres, "prebuilt_path", lambda v: tmp_path / f"prebuilt-libs-idf-{v}.json")
    out = pres.collect_from_zip(zpath, "9.9.9", zip_url="https://example.invalid/acme.zip")
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["archives"] == {"components/acme/lib/libacme.a": ["acme_start", "acme_stop"]}
    assert doc["source"]["url"] == "https://example.invalid/acme.zip"
    assert doc["source"]["sha256"] == hashlib.sha256(zpath.read_bytes()).hexdigest()
    assert doc["source"]["bytes"] == zpath.stat().st_size
    # the loader the presence code uses reads the same file
    assert pres.load_prebuilt("9.9.9") == doc["archives"]


def test_archive_reader_ignores_non_archives(tmp_path):
    p = tmp_path / "plain.a"
    p.write_bytes(b"not an archive")
    assert pb.archive_functions(p) == []


# ---------------------------------------------------------------- ESP-IDF presence

def _idf_item(tmp_path: Path, components: dict[str, dict]) -> Path:
    item = tmp_path / "idf-item"
    item.mkdir()
    (item / "project_description.json").write_text(json.dumps({"build_component_info": components}), encoding="utf-8")
    return item


IDF = "/opt/esp/idf"


def test_idf_component_directory_decides_presence(tmp_path):
    item = _idf_item(tmp_path, {"acme_net": {"dir": f"{IDF}/components/acme_net"},
                                "acme_ble": {"dir": f"{IDF}/components/acme_ble"}})
    truth = {"family": "esp-idf", "modules": [
        {"name": "component-acme_net", "version": "v1", "purl": ""},
        {"name": "component-acme_ble", "version": "v1", "purl": ""},
    ]}
    cus = [f"{IDF}/components/acme_net/src/net.c"]
    out = pres._idf_presence(item, truth, cus, set(), {})
    assert out["component-acme_net"][0] == "yes"
    assert out["component-acme_ble"][0] == "no"
    assert "no CU" in out["component-acme_ble"][1]


def test_directory_prefix_needs_a_path_boundary(tmp_path):
    item = _idf_item(tmp_path, {"acme": {"dir": f"{IDF}/components/acme"}})
    truth = {"family": "esp-idf", "modules": [{"name": "component-acme", "version": "", "purl": ""}]}
    out = pres._idf_presence(item, truth, [f"{IDF}/components/acme_extra/x.c"], set(), {})
    assert out["component-acme"][0] == "no"


def test_no_dwarf_means_unknown_never_no(tmp_path):
    item = _idf_item(tmp_path, {"acme_net": {"dir": f"{IDF}/components/acme_net"}})
    truth = {"family": "esp-idf", "modules": [{"name": "component-acme_net", "version": "", "purl": ""}]}
    out = pres._idf_presence(item, truth, None, set(), {})
    assert out["component-acme_net"][0] == "unknown"


def test_submodule_path_reads_dash_and_slash_alike(tmp_path):
    item = _idf_item(tmp_path, {})
    truth = {"family": "esp-idf", "modules": [{"name": "submodule-acme-controller/lib_x", "version": "", "purl": ""}]}
    archives = {"components/acme/controller/lib_x/libacme_ctl.a": ["acme_ctl_start", "acme_ctl_stop"]}
    # the ELF defines both symbols: K is 2 here, so with PREBUILT_K lowered for the test the module is present
    elf_defs = {"acme_ctl_start", "acme_ctl_stop", "main"}
    old = pres.K_YES
    try:
        pres.K_YES = 2
        out = pres._idf_presence(item, truth, None, elf_defs, archives)
        assert out["submodule-acme-controller/lib_x"][0] == "yes"
        # two unique symbols, K_YES 3: fewer than K_YES, so yes only when all of them are defined
        pres.K_YES = 3
        out = pres._idf_presence(item, truth, None, elf_defs, archives)
        assert out["submodule-acme-controller/lib_x"][0] == "yes"
        out = pres._idf_presence(item, truth, None, {"acme_ctl_start"}, archives)
        assert out["submodule-acme-controller/lib_x"][0] == "unknown"
        assert "1 of 2 unique" in out["submodule-acme-controller/lib_x"][1]
    finally:
        pres.K_YES = old


def test_archive_only_module_is_no_without_enough_symbols(tmp_path):
    item = _idf_item(tmp_path, {})
    truth = {"family": "esp-idf", "modules": [{"name": "submodule-acme_phy-lib", "version": "", "purl": ""}]}
    archives = {"components/acme_phy/lib/libphy.a": [f"phy_fn_{i}" for i in range(40)]}
    out = pres._idf_presence(item, truth, None, {"main"}, archives)
    assert out["submodule-acme_phy-lib"][0] == "no"
    assert "0 of 40 unique" in out["submodule-acme_phy-lib"][1]
    out = pres._idf_presence(item, truth, None, {f"phy_fn_{i}" for i in range(40)}, archives)
    assert out["submodule-acme_phy-lib"][0] == "yes"


def test_a_library_built_only_for_other_chips_is_no_whatever_names_it_shares(tmp_path):
    """The SDK links only the build target's archives (lib/<target>/): a module whose archives all lie in other chips'
    directories is not in the image, even when some of its symbol names are defined there (by other code)."""
    item = _idf_item(tmp_path, {})
    pd = json.loads((item / "project_description.json").read_text(encoding="utf-8"))
    (item / "project_description.json").write_text(json.dumps(dict(pd, target="esp32")), encoding="utf-8")
    truth = {"family": "esp-idf", "modules": [{"name": "submodule-acme_bt-lib_fam", "version": "", "purl": ""}]}
    syms = [f"fam_fn_{i}" for i in range(40)]
    other = {"components/acme_bt/lib_fam/esp32c3/libfam.a": syms, "components/acme_bt/lib_fam/esp32s3/libfam.a": syms}
    out = pres._idf_presence(item, truth, None, set(syms[:5]), other)
    assert out["submodule-acme_bt-lib_fam"][0] == "no" and "esp32c3, esp32s3" in out["submodule-acme_bt-lib_fam"][1]
    # one directory is the target's: the symbol rule decides (5 of 40 defined: unknown)
    mine = dict(other, **{"components/acme_bt/lib_fam/esp32/libfam.a": syms})
    assert pres._idf_presence(item, truth, None, set(syms[:5]), mine)["submodule-acme_bt-lib_fam"][0] == "unknown"
    assert pres._chip_dirs("components/acme/lib/libx.a") == set()


def test_an_archive_symbol_the_builds_own_source_defines_is_not_the_archives(tmp_path):
    """lwip's lwip_default_hooks.c defines lwip_hook_ip6_input, which openthread's library defines too: a name whose
    definition lies in a compile unit of the build's own source is not evidence of the archive."""
    item = _idf_item(tmp_path, {})
    truth = {"family": "esp-idf", "modules": [{"name": "submodule-acme_ot-lib", "version": "", "purl": ""}]}
    archives = {"components/acme_ot/lib/libot.a": [f"ot_fn_{i}" for i in range(40)] + ["net_hook_in"]}
    defs = {"net_hook_in", "main"}
    assert pres._idf_presence(item, truth, None, defs, archives)["submodule-acme_ot-lib"][0] == "unknown"
    out = pres._idf_presence(item, truth, None, defs, archives, {"net_hook_in"})
    assert out["submodule-acme_ot-lib"][0] == "no" and "0 of 41 unique" in out["submodule-acme_ot-lib"][1]


def test_small_library_with_no_symbol_in_the_image_is_no(tmp_path):
    item = _idf_item(tmp_path, {})
    truth = {"family": "esp-idf", "modules": [{"name": "submodule-acme_bt-lib_c5", "version": "", "purl": ""}]}
    archives = {"components/acme_bt/lib_c5/libc5.a": [f"c5_fn_{i}" for i in range(6)]}  # fewer than K_YES in all
    out = pres._idf_presence(item, truth, None, {"main"}, archives)
    assert out["submodule-acme_bt-lib_c5"][0] == "no" and "0 of 6 unique" in out["submodule-acme_bt-lib_c5"][1]
    out = pres._idf_presence(item, truth, None, {"c5_fn_0"}, archives)
    assert out["submodule-acme_bt-lib_c5"][0] == "unknown"


def test_absolute_symbols_are_rom_addresses_not_code_in_the_image(tmp_path):
    elf = tmp_path / "acme.elf"
    elf.write_bytes(_elf64_object(["acme_linked"], undefined=["acme_missing"], absolute=["acme_in_rom"]))
    assert pres.elf_defined_symbols(elf) == {"acme_linked"}


def test_application_modules_are_the_projects_own_code(tmp_path):
    proj = "/work/acme-proj"
    item = _idf_item(tmp_path, {"main": {"dir": f"{proj}/main"},
                                "acme_fetched": {"dir": f"{proj}/managed_components/acme__fetched"},
                                "acme_net": {"dir": f"{IDF}/components/acme_net"}})
    pd = json.loads((item / "project_description.json").read_text(encoding="utf-8"))
    pd["project_path"] = proj
    (item / "project_description.json").write_text(json.dumps(pd), encoding="utf-8")
    truth = {"family": "esp-idf", "modules": [{"name": "component-main", "version": "1", "purl": ""},
                                              {"name": "component-acme_fetched", "version": "2", "purl": ""},
                                              {"name": "component-acme_net", "version": "v1", "purl": ""}]}
    assert pres.application_modules(item, truth) == {"component-main"}


def test_application_and_toolchain_runtime_modules_are_neutral_in_the_manifest():
    truth = [{"name": "component-main", "version": "1", "role": "application",
              "present": {"headline": "yes", "elf": "yes"}},
             {"name": "newlib", "version": "4.3.0", "present": {"headline": "yes", "elf": "yes"}},
             {"name": "component-acme_net", "version": "v1", "present": {"headline": "yes", "elf": "yes"}}]
    r = match_components(truth, [{"name": "acme_net", "version": "1"}, {"name": "newlib", "version": "4.3.0"}])
    assert r["total"] == 1 and r["found"] == 1 and r["total_all"] == 1 and r["missing"] == []
    assert r["answered"] == 1 and r["wrong"] == 0


def test_archive_owner_is_most_specific_scope_and_siblings_drop_out(tmp_path):
    item = _idf_item(tmp_path, {"acme_bt": {"dir": f"{IDF}/components/acme_bt"}})
    modules = [
        {"name": "component-acme_bt", "version": "", "purl": ""},
        {"name": "submodule-acme_bt-lib_c3", "version": "", "purl": ""},
        {"name": "submodule-acme_bt-lib_c5", "version": "", "purl": ""},
    ]
    archives = {
        "components/acme_bt/common/y.a": ["acme_common"],
        "components/acme_bt/lib_c3/x.a": ["acme_c3_only", "acme_shared"],
        "components/acme_bt/lib_c5/z.a": ["acme_c5_only", "acme_shared"],
    }
    info = {"acme_bt": {"dir": f"{IDF}/components/acme_bt"}}
    owners = pres.archive_owners(modules, info, archives)
    assert owners["components/acme_bt/common/y.a"] == "component-acme_bt"
    assert owners["components/acme_bt/lib_c3/x.a"] == "submodule-acme_bt-lib_c3"
    uniq = pres.unique_symbols(owners, archives)
    assert uniq["submodule-acme_bt-lib_c3"] == {"acme_c3_only"}  # acme_shared is also in the c5 library
    assert uniq["component-acme_bt"] == {"acme_common"}
    out = pres._idf_presence(item, {"family": "esp-idf", "modules": modules}, None,
                             {"acme_c3_only", "acme_shared"}, archives)
    # one unique symbol, fewer than K_YES: yes because it is defined in the ELF
    assert out["submodule-acme_bt-lib_c3"][0] == "yes"


def test_toolchain_without_source_is_build_tool_and_unknown_otherwise(tmp_path):
    item = _idf_item(tmp_path, {})
    truth = {"family": "esp-idf", "modules": [
        {"name": "toolchain-acme-elf", "version": "", "purl": "pkg:github/acme/crosstool-NG@v1"},
        {"name": "acme-framework", "version": "5", "purl": "pkg:github/acme/framework@abc"},
    ]}
    out = pres._idf_presence(item, truth, [], set(), {})
    assert out["toolchain-acme-elf"] == ("no", "build tool, not linked")
    assert out["acme-framework"][0] == "unknown"


def test_purl_fragment_gives_directory(tmp_path):
    item = _idf_item(tmp_path, {})
    truth = {"family": "esp-idf", "modules": [
        {"name": "HTTP Parser", "version": "2.7.0",
         "purl": "pkg:github/acme/framework@abc#components/acme_parser"}]}
    out = pres._idf_presence(item, truth, [f"{IDF}/components/acme_parser/parser.c"], set(), {})
    assert out["HTTP Parser"][0] == "yes"


def test_bootloader_is_headline_bytes_and_elf_no(tmp_path):
    item = _idf_item(tmp_path, {"bootloader": {"dir": f"{IDF}/components/bootloader"}})
    truth = {"family": "esp-idf", "version": "5.4.5", "elf": "app.elf", "headline": "merged.bin",
             "modules": [{"name": "component-bootloader", "version": "v1", "purl": ""}]}
    (item / "bootloader.bin").write_bytes(b"\x01\x02\x03boot")
    (item / "merged.bin").write_bytes(b"\xff" * 16 + b"\x01\x02\x03boot" + b"\xff" * 4)
    st, basis = pres._bootloader_in_headline(item, truth)
    assert st == "yes"
    (item / "merged.bin").write_bytes(b"\xff" * 16)
    assert pres._bootloader_in_headline(item, truth)[0] == "no"
    out = pres._idf_presence(item, truth, [f"{IDF}/components/bootloader/x.c"], set(), {})
    assert out["component-bootloader"][0] == "no"


def test_an_embedded_module_is_decided_by_its_symbols_and_the_bootloaders_bytes(tmp_path):
    """micro-ecc has no directory or archive of its own in the manifest (a bootloader-subproject component): uECC_*
    functions defined in the ELF make it present unless tinycrypt's ecc.c defines them, none makes it absent from the
    ELF; the headline adds the bootloader, present there only when its curve table is in bootloader.bin."""
    item = _idf_item(tmp_path, {})
    truth = {"family": "esp-idf", "modules": [{"name": "micro-ecc", "version": "1.1",
                                               "purl": "pkg:github/acme/micro-ecc@abc"}]}
    cus = [f"{IDF}/components/acme_net/net.c"]
    assert pres._idf_presence(item, truth, cus, {"uECC_verify", "acme_x"}, {})["micro-ecc"][0] == "yes"
    assert pres._idf_presence(item, truth, cus, {"acme_x"}, {})["micro-ecc"][0] == "no"
    # tinycrypt (derived from micro-ecc) defines the same uECC_* names: its ecc.c compile unit says whose they are
    twin = cus + [f"{IDF}/components/acme_bt/common/tinycrypt/src/ecc.c"]
    assert pres._idf_presence(item, truth, twin, {"uECC_verify"}, {})["micro-ecc"][0] == "no"
    assert pres._idf_presence(item, truth, None, {"uECC_verify"}, {})["micro-ecc"][0] == "unknown"
    sig = pres.EMBEDDED["micro-ecc"][1]
    (item / "bootloader.bin").write_bytes(b"\x01boot" + sig[:40])
    assert pres._embedded_in_bootloader(item, sig)[0] == "no"
    (item / "bootloader.bin").write_bytes(b"\x01boot" + sig + b"\x00")
    assert pres._embedded_in_bootloader(item, sig)[0] == "yes"


# ---------------------------------------------------------------- Zephyr presence

def test_zephyr_listed_source_in_cu_makes_module_present(tmp_path):
    item = tmp_path / "zephyr-item"
    (item / "spdx").mkdir(parents=True)
    (item / "spdx" / "zephyr.spdx").write_text(
        "PackageName: acme-sources\nFileName: ./acme/src/acme_a.c\nFileName: ./acme/src/acme_b.c\n\n"
        "PackageName: other-sources\nFileName: ./other/other.c\n", encoding="utf-8")
    truth = {"family": "zephyr", "modules": [{"name": "acme", "version": ""}, {"name": "other", "version": ""}]}
    cus = ["/work/zephyr/9.9.9/modules/acme/src/acme_a.c", "/work/zephyr/9.9.9/zephyr/kernel/x.c"]
    out = pres._zephyr_presence(item, truth, cus)
    assert out["acme"][0] == "yes"
    assert out["other"][0] == "no"
    assert pres._zephyr_presence(item, truth, None)["acme"][0] == "unknown"


# ---------------------------------------------------------------- annotation: idempotent, original kept

def test_annotate_keeps_original_and_is_idempotent(tmp_path, monkeypatch):
    item = _idf_item(tmp_path, {"acme_net": {"dir": f"{IDF}/components/acme_net"}})
    truth = {"corpus": "D", "item": "idf-x", "family": "esp-idf", "version": "5.4.5", "elf": "",
             "headline": "", "modules": [{"name": "component-acme_net", "version": "v1", "purl": ""}]}
    (item / "truth.json").write_text(json.dumps(truth), encoding="utf-8")
    monkeypatch.setattr(pres, "load_prebuilt", lambda v: {})
    once = pres.annotate_item(item, dict(truth))
    (item / "truth.json").write_text(json.dumps(once), encoding="utf-8")
    assert (item / "truth.before-presence.json").read_text(encoding="utf-8") == json.dumps(truth)
    twice = pres.annotate_item(item, dict(truth))
    assert twice == once
    assert once["modules"][0]["present"] == {"headline": "unknown", "elf": "unknown"}
    assert "presence_basis" in once["modules"][0]


# ---------------------------------------------------------------- matching with presence

def _mods():
    return [
        {"name": "acme-net", "version": "1.2.3", "present": {"headline": "yes", "elf": "yes"}},
        {"name": "acme-ble", "version": "2.0.0", "present": {"headline": "no", "elf": "no",
                                                             "basis": "x"},
         "presence_basis": "elf: no CU under components/acme_ble"},
        {"name": "acme-usb", "version": "3.0.0", "present": {"headline": "unknown", "elf": "unknown"}},
        {"name": "acme-old", "version": "1.0.0"},  # old truth file: no presence, so unknown
    ]


def test_denominator_excludes_no_but_keeps_unknown():
    comps = [{"name": "acme-net", "version": "1.2.3"}]
    res = match_components(_mods(), comps, "headline")
    assert res["total"] == 3 and res["found"] == 1
    assert res["total_all"] == 4 and res["found_all"] == 1
    assert res["yes"] == 1 and res["no"] == 1 and res["unknown"] == 2
    assert [x["key"] for x in res["excluded"]] == ["acme-ble"]
    assert res["missing"] == ["acme-old", "acme-usb"]


def test_reported_component_the_image_does_not_contain_is_wrong():
    comps = [{"name": "acme-net", "version": "1.2.3"}, {"name": "acme-ble", "version": "2.0.0"}]
    res = match_components(_mods(), comps, "headline")
    claims = [w for w in res["wrong_examples"] if "presence" in w]
    assert len(claims) == 1
    assert claims[0]["why"] == "claims a component the image does not contain"
    assert res["wrong"] == 1
    assert res["answered"] == 2


def test_views_differ_by_presence():
    mods = [{"name": "acme-x", "version": "", "present": {"headline": "yes", "elf": "no"}}]
    comps = [{"name": "acme-x", "version": ""}]
    assert match_components(mods, comps, "headline")["wrong"] == 0
    assert match_components(mods, comps, "elf")["wrong"] == 1


def test_truth_without_presence_scores_as_before():
    mods = [{"name": "acme-a", "version": "1.0"}, {"name": "acme-b", "version": "2.0"}]
    res = match_components(mods, [{"name": "acme-a", "version": "1.0"}], "headline")
    assert res["found"] == 1 and res["total"] == 2 and res["unknown"] == 2 and res["no"] == 0
    assert res["found_all"] == 1 and res["total_all"] == 2


def test_alias_keys_share_presence():
    # two manifest spellings of one key: yes wins over no
    mods = [{"name": "mbed-tls", "version": "3.6.7", "present": {"headline": "no", "elf": "no"}},
            {"name": "component-mbedtls", "version": "v5", "present": {"headline": "yes", "elf": "yes"}}]
    res = match_components(mods, [{"name": "mbedtls", "version": "3.6.7"}], "elf")
    assert res["no"] == 0 and res["yes"] == 1 and res["wrong"] == 0 and res["found"] == 1


@pytest.mark.parametrize("view", ["headline", "elf"])
def test_missing_list_is_full(view):
    mods = [{"name": f"acme-{i}", "version": "", "present": {"headline": "yes", "elf": "yes"}} for i in range(30)]
    res = match_components(mods, [], view)
    assert len(res["missing"]) == 30
