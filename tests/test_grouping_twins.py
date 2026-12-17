"""One real component once, under its project's name (compose/passes/twins.py, compose/images.py). Invented trees."""

from __future__ import annotations

import types

from firmbom.analyze.detectors.binary_meta import module_project
from firmbom.analyze.detectors.peripheral_firmware import _firmware_name
from firmbom.compose.compose import Composer, _Comp
from firmbom.compose.images import fold_nested_images
from firmbom.model import ORIGIN_OSS, Component, Evidence
from firmbom.scan import scan

from test_build_paths import _tar

R = "fw.bin/rootfs/"


def _composer(*comps: _Comp, files: tuple[str, ...] = ()) -> Composer:
    paths = {f for c in comps for f in c.files} | {R + f for f in files}
    nodes = [types.SimpleNamespace(path=p, rel=p.removeprefix(R)) for p in sorted(paths)]
    composer = Composer(types.SimpleNamespace(nodes=nodes), None)
    composer.comps = {c.key: c for c in comps}
    for c in comps:
        if c.owner:
            for f in sorted(c.files):
                composer.file_owner.setdefault(f, c.key)
    return composer


def _pkg(name: str, version: str, files: list[str], source: str = "", **props: str) -> _Comp:
    comp = _Comp(key=(f"pkg:{name}", version), name=name, version=version, type="library", origin=ORIGIN_OSS,
                 purl_type="opkg", namespace="openwrt", files={R + f for f in files}, owner=True,
                 group_key=f"pkg:{name}")
    comp.evidence = [Evidence("package-db:opkg", f"Package: {name}", R + "usr/lib/opkg/status", "", 0.95)]
    if source:
        comp.properties["firmbom:source_path"] = source
    comp.properties.update({f"firmbom:{k}": v for k, v in props.items()})
    return comp


def _sig(name: str, version: str | None, files: list[str], hosts: tuple = (), sig: str = "") -> _Comp:
    sid = sig or name.replace("-", "_")
    comp = _Comp(key=(f"sig:{sid}", version or ""), name=name, version=version, type="library", origin=ORIGIN_OSS,
                 purl_type="generic", files={R + f for f in files}, group_key=f"sig:{sid}")
    comp.evidence = [Evidence(f"signature:{sid}", "markers", R + f, "", 0.9) for f in files]
    comp.properties["firmbom:signature"] = sid
    comp.embedded_in = {h.key if isinstance(h, _Comp) else ("file", R + h) for h in hosts}
    return comp


def _names(composer: Composer) -> list[str]:
    return sorted(f"{c.name}@{c.version or '-'}" for c in composer.comps.values())


# ---------------------------------------------------------------- vendor feeds

def test_a_vendor_feed_build_of_a_project_is_that_project():
    feed = "acme/feeds/gpl/acme-wide-dhcpv6"
    client = _pkg("acme-wide-dhcpv6-client", "20080615-11", ["usr/sbin/dhcp6c"], feed, pkg_depends="libc")
    server = _pkg("acme-wide-dhcpv6-server", "20080615-11", ["usr/sbin/dhcp6s"], feed)
    seen = _sig("wide-dhcpv6", None, ["usr/sbin/dhcp6c", "usr/sbin/dhcp6s"], (client, server))
    c = _composer(client, server, seen)
    c._map_vendor_feed_packages()
    assert _names(c) == ["wide-dhcpv6@20080615"]
    only = next(iter(c.comps.values()))
    assert only.purl_type == "generic" and not only.embedded_in
    assert only.files == {R + "usr/sbin/dhcp6c", R + "usr/sbin/dhcp6s"}
    assert only.properties["firmbom:package_name"] == "acme-wide-dhcpv6-client, acme-wide-dhcpv6-server"
    assert only.properties["firmbom:package_version"] == "20080615-11"
    assert only.properties["firmbom:pkg_provides"] == "acme-wide-dhcpv6-client,acme-wide-dhcpv6-server"
    assert set(c.file_owner.values()) == {only.key}


def test_a_feed_name_the_data_knows_is_mapped_without_a_sighting():
    ndisc = _pkg("acme-ndisc", "0.9.9-1", ["usr/sbin/rdnssd"], "acme/feeds/gpl/acme-ndisc")
    proxy = _pkg("acme-igmpproxy", "1", ["sbin/igmpproxy"], "acme/feeds/user/acme-igmpproxy")
    own = _pkg("acme-radvd", "2.0", ["sbin/x"], "acme/feeds/own/acme-radvd")
    other = _pkg("acme-flash", "1", ["bin/flash"], "acme/feeds/user/acme-flash")
    c = _composer(ndisc, proxy, own, other)
    c._map_vendor_feed_packages()
    assert _names(c) == ["acme-flash@1", "acme-radvd@2.0", "igmpproxy@-", "ndisc6@0.9.9"]


def test_a_feed_package_stating_another_release_stays_beside_the_sighting():
    pkg = _pkg("acme-proftpd", "1.3.4-1", ["usr/sbin/proftpd"], "acme/feeds/gpl/acme-proftpd")
    seen = _sig("proftpd", "1.3.5", ["usr/sbin/proftpd"], (pkg,))
    c = _composer(pkg, seen)
    c._map_vendor_feed_packages()
    assert _names(c) == ["acme-proftpd@1.3.4-1", "proftpd@1.3.5"]


# ---------------------------------------------------------------- kernel modules

def _module(name: str, version: str | None = None) -> _Comp:
    comp = _Comp(key=(f"kmod:{name}", version or ""), name=f"kmod-{name}", version=version, type="library",
                 origin=ORIGIN_OSS, purl_type="generic", files={R + f"lib/modules/6.1/{name}.ko"}, owner=True,
                 group_key=f"kmod:{name}", properties={"firmbom:kernel_module": name})
    comp.evidence = [Evidence("elf:modinfo", f"kernel module {name}", R + f"lib/modules/6.1/{name}.ko", "", 0.9)]
    return comp


def test_module_files_a_package_lists_are_the_packages():
    package = _pkg("kmod-cfg80211", "4.4.18-1", ["lib/modules/6.1/cfg80211.ko", "lib/modules/6.1/compat.ko",
                                                 "lib/modules/6.1/vdrv.ko"])
    c = _composer(package, _module("cfg80211"), _module("compat"), _module("vdrv", "7.2"))
    c._fold_module_files()
    assert _names(c) == ["kmod-cfg80211@4.4.18-1", "kmod-compat@-", "kmod-vdrv@7.2"]
    kept = c.comps[package.key]
    assert kept.properties["firmbom:kernel_modules"] == "cfg80211"
    assert "firmbom:kernel_module" not in kept.properties  # the package is no single module of the kernel
    for name in ("kmod-compat", "kmod-vdrv"):  # another name or another release: its own entry, inside
        part = next(x for x in c.comps.values() if x.name == name)
        assert part.properties["firmbom:part_of"] == "kmod-cfg80211" and part.embedded_in == {package.key}


def test_a_bus_glue_module_is_part_of_its_driver():
    c = _composer(_module("wdrv", "11.1-P39"), _module("wdrv_sdio", "11.1-10.3"), _module("other_sdio", "1.0"))
    c._fold_module_files()
    parts = {x.name: x.properties.get("firmbom:part_of") for x in c.comps.values()}
    assert parts == {"kmod-wdrv": None, "kmod-wdrv_sdio": "kmod-wdrv", "kmod-other_sdio": None}


# ---------------------------------------------------------------- unversioned twins

def test_an_unversioned_twin_joins_the_release_its_files_state():
    glibc = _sig("glibc", "2.30", ["lib/ld-2.30.so", "lib/libc-2.30.so"])
    twin = _sig("glibc", None, ["lib/ld-2.30.so", "lib/libcrypt-2.30.so"], ("lib/libcrypt-2.30.so",), sig="floor")
    c = _composer(glibc, twin)
    c._fold_unversioned_twins()
    assert _names(c) == ["glibc@2.30"]
    assert R + "lib/libcrypt-2.30.so" in c.comps[glibc.key].files
    assert not c.comps[glibc.key].embedded_in


def test_an_application_descriptor_and_a_component_of_its_name_stay_apart():
    app = _sig("acme_store", "1", ["app.bin"])
    app.type, app.group_key, app.key = "application", "firmware:acme", ("firmware:acme", "1")
    app.evidence = [Evidence("firmware:esp_app_desc", "ESP-IDF application descriptor", R + "app.bin", "", 0.9)]
    part = _sig("acme_store", None, ["app.bin"], sig="idf_acme_store")
    c = _composer(app, part)
    c._fold_unversioned_twins()
    assert _names(c) == ["acme_store@-", "acme_store@1"]
    plain = _sig("acme_store", "1", ["app.bin"], sig="other")
    plain.type = "application"  # the split alone, without a descriptor, also keeps them apart
    c = _composer(plain, _sig("acme_store", None, ["app.bin"], sig="idf_acme_store"))
    c._fold_unversioned_twins()
    assert len(c.comps) == 2


def test_files_of_sibling_packages_belong_to_the_same_c_library():
    source = "package/libs/toolchain"
    libc = _pkg("libc", "2.19-1", ["lib/libc.so.6"], source)
    pthread = _pkg("libpthread", "2.19-1", ["lib/libpthread-2.19.so"], source)
    ldd = _pkg("ldd", "2.19-1", ["usr/bin/ldd"], source)
    twin = _sig("glibc", None, ["lib/libpthread-2.19.so", "usr/bin/ldd"], (pthread, ldd))
    c = _composer(libc, pthread, ldd, twin)
    c._fold_unversioned_twins()
    assert _names(c) == ["ldd@2.19-1", "libc@2.19-1", "libpthread@2.19-1"]
    assert c.comps[libc.key].files == {R + "lib/libc.so.6"}  # the other packages keep their own files


def test_a_copy_inside_another_program_is_no_twin():
    zlib = _sig("zlib", "1.2.11", ["usr/lib/libz.so.1.2.11"])
    static = _sig("zlib", None, ["usr/sbin/pppdump"], ("usr/sbin/pppdump",))
    c = _composer(zlib, static)
    c._fold_unversioned_twins()
    assert _names(c) == ["zlib@-", "zlib@1.2.11"]


def test_two_releases_of_a_project_leave_the_twin_alone():
    one = _sig("acme", "1.0", ["usr/bin/a"])
    two = _sig("acme", "2.0", ["usr/bin/a"], sig="acme2")
    two.name = "acme"
    twin = _sig("acme", None, ["usr/bin/a"], sig="floor")
    c = _composer(one, two, twin)
    c._fold_unversioned_twins()
    assert _names(c) == ["acme@-", "acme@1.0", "acme@2.0"]


def test_the_same_sighting_on_another_of_the_projects_files_is_one_component():
    program = _sig("acme-authenticator", "1.09", ["usr/bin/acme-authenticator"], sig="acme_auth")
    module = _sig("acme-authenticator", None, ["usr/lib/security/pam_acme_authenticator.so"], sig="acme_auth")
    c = _composer(program, module)
    c._fold_unversioned_twins()
    assert _names(c) == ["acme-authenticator@1.09"]


# ---------------------------------------------------------------- packages of one project, bundled parts

def test_packages_of_a_projects_source_are_its_parts():
    source = "vendor/vendor/gst1-plugins-base-rtk"
    mods = [_pkg(f"gst1-mod-{n}-rtk", "1.6.4-1", [f"usr/lib/gstreamer-1.0/libgst{n}.so"], source) for n in "ab"]
    meta = _pkg("gst1-plugins-base-rtk", "1.6.4-1", [], source)
    project = _sig("gst-plugins-base", "1.6.4", ["usr/lib/gstreamer-1.0/libgsta.so",
                                                 "usr/lib/gstreamer-1.0/libgstb.so"], tuple(mods))
    c = _composer(*mods, meta, project)
    c._nest_source_packages()
    assert all(c.comps[m.key].properties["firmbom:part_of"] == "gst-plugins-base" for m in [*mods, meta])
    assert not c.comps[project.key].embedded_in


def test_a_source_with_a_package_of_the_projects_name_is_left_alone():
    source = "package/libs/acme"
    main = _pkg("acme", "1.0-1", ["usr/lib/libacme.so"], source)
    util = _pkg("acme-util", "1.0-1", ["usr/bin/acme"], source)
    project = _sig("acme", "1.0", ["usr/bin/acme"], (util,))
    c = _composer(main, util, project)
    c._nest_source_packages()
    assert "firmbom:part_of" not in c.comps[util.key].properties


def test_c_library_packages_and_bundled_libraries_are_parts():
    source = "package/toolchain"
    libc = _pkg("libc", "-1", ["lib/libuClibc.so"], source)
    pthread = _pkg("libpthread", "-1", ["lib/libpthread.so"], source)
    jquery = _sig("jquery", "3.6.0", ["www/app.js"], ("www/app.js",))
    sizzle = _sig("sizzle", "2.3.6", ["www/app.js"], ("www/app.js",))
    elsewhere = _sig("normalize.css", "3.0.1", ["www/site.css"], ("www/site.css",))
    c = _composer(libc, pthread, jquery, sizzle, elsewhere)
    c._nest_c_library_parts()
    c._nest_bundled_parts()
    parts = {x.name: x.properties.get("firmbom:part_of") for x in c.comps.values()}
    assert parts == {"libc": None, "libpthread": "libc", "jquery": None, "sizzle": "jquery", "normalize.css": None}


def test_toolchain_runtime_packages_are_parts_of_the_compiler_of_their_series():
    source = "package/libs/toolchain"
    libgcc = _pkg("libgcc", "4.9-linaro-1", ["lib/libgcc_s.so.1"], source)
    libstdcpp = _pkg("libstdcpp", "4.8-linaro-1", ["lib/libstdc++.so.6"], source)
    gcc = _sig("gcc", "4.9.4", ["usr/bin/app"])
    c = _composer(libgcc, libstdcpp, gcc)
    c._nest_compiler_runtime()
    parts = {x.name: x.properties.get("firmbom:part_of") for x in c.comps.values()}
    assert parts == {"gcc": None, "libgcc": "gcc", "libstdcpp": None}  # 4.8 is another release


# ---------------------------------------------------------------- names read from the bytes

def test_an_installers_statement_of_a_programs_own_name_is_one_entry():
    program = _Comp(key=("name:viewer", ""), name="Viewer Plugin", version=None, type="application",
                    origin=ORIGIN_OSS, files={R + "setup.exe"}, group_key="name:viewer")
    program.evidence = [Evidence("pe:versioninfo", "ProductName", R + "setup.exe", "", 0.6)]
    stated = _Comp(key=("installer:viewer", ""), name="Viewer Plugin", version=None, type="application",
                   origin=ORIGIN_OSS, group_key="installer:viewer")
    stated.evidence = [Evidence("installer:inno", "installer", R + "setup.exe", "", 0.6)]
    c = _composer(program, stated)
    c._fold_statements()
    assert list(c.comps) == [program.key] and len(program.evidence) == 2


def test_a_generically_named_wifi_module_takes_its_source_trees_name():
    mi = {"author": ["Realtek Semiconductor Corp."], "description": ["Realtek Wireless Lan Driver"]}
    code = b"\x7fELF..\x00/build/rtl88x2CU_WiFi_linux_v5.12.1-14/core/rtw_cmd.c\x00"
    assert module_project("wlan", mi, lambda: code) == ("rtl88x2cu", "Realtek Semiconductor Corp.")
    assert module_project("wlan", mi, lambda: b"\x7fELF no paths") is None
    assert module_project("wlan", {"author": ["Acme"]}, lambda: code) is None


def test_mediatek_firmware_is_named_for_the_chip():
    assert _firmware_name("mediatek", "wifi_ram_code_mt7663") == "mt7663-firmware"
    assert _firmware_name("mediatek", "bt_ram_code_mt7961_1") == "mt7961-bt-firmware"
    assert _firmware_name("mediatek", "mt7615_rom_patch") == "mt7615-patch-firmware"
    assert _firmware_name("ath10k", "qca988x-hw2.0") == "ath10k-qca988x-hw2.0-firmware"


def test_elfutils_libelf_is_reported_as_elfutils(tmp_path):
    code = b"\x00".join([b"invalid `Elf' handle", b"invalid ELF file data", b"ELF version not set",
                         b"parent->kind == ELF_K_AR", b"elf->fildes != -1", b"-elf_getaroff.c"])
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/lib/libelf.so.1": b"\x7fELF" + b"\x00" * 60 + code + b"\x00"})
    names = {c.name for c in scan(img, tmp_path / "w", isolate=False).components}
    assert "elfutils" in names and "elfutils libelf" not in names, names


# ---------------------------------------------------------------- nested images

def _placed(ref: str, name: str, version: str | None, image: str, path: str, **extra) -> Component:
    return Component(bom_ref=ref, name=name, version=version, type="library", origin=ORIGIN_OSS,
                     purl=f"pkg:opkg/{name}@{version}", files=[path], properties={"firmbom:image": image}, **extra)


def test_nested_images_list_one_package_once_and_sibling_images_keep_theirs():
    inner, other = "fw.out/tmp/initramfs", "other.out"
    comps = [_placed("a", "mtd", "21", "fw.out", "f/fw.out/sbin/mtd"),
             _placed("b", "mtd", "21", inner, f"f/{inner}/sbin/mtd"),
             _placed("c", "mtd", "22", inner, f"f/{inner}/sbin/mtd2"),
             _placed("d", "mtd", "21", other, "f/other.out/sbin/mtd"),
             _placed("e", "stat", None, inner, f"f/{inner}/usr/bin/stat"),
             _placed("f", "stat", "11.1", "fw.out", "f/fw.out/usr/bin/stat")]
    extra = {"file_owner": {f: c.bom_ref for c in comps for f in c.files},
             "dependencies": {"b": ["c"], "a": ["b"], "d": ["b"]}}
    out = fold_nested_images(comps, extra, lambda p: "same" if p.endswith(("/mtd", "/stat")) else "x")
    assert sorted(c.bom_ref for c in out) == ["a", "c", "d", "f"]
    kept = next(c for c in out if c.bom_ref == "a")
    assert kept.files == ["f/fw.out/sbin/mtd", f"f/{inner}/sbin/mtd"]
    assert kept.properties["firmbom:also_in_images"] == inner
    assert extra["file_owner"][f"f/{inner}/sbin/mtd"] == "a"
    assert extra["dependencies"] == {"a": ["c"], "d": ["a"]}


def test_a_package_that_is_a_part_in_one_image_only_is_still_one_package():
    comps = [_placed("a", "libgcc", "4.9-1", "fw.out", "f/fw.out/lib/libgcc_s.so.1"),
             _placed("b", "libgcc", "4.9-1", "fw.out/initramfs", "f/fw.out/initramfs/lib/libgcc_s.so.1")]
    for c in comps:
        c.evidence = [Evidence("package-db:opkg", "status", c.files[0], "", 0.9)]
    comps[0].properties["firmbom:part_of"] = "gcc"
    out = fold_nested_images(comps, {"file_owner": {}, "dependencies": {}}, lambda p: "same")
    assert [c.bom_ref for c in out] == ["a"] and out[0].properties["firmbom:part_of"] == "gcc"


def test_unrelated_images_are_not_folded():
    comps = [_placed("a", "agent", "2.4", "x/main.img", "p/x/main.img/a"),
             _placed("b", "agent", "2.4", "x/copy.img", "p/x/copy.img/a")]
    extra = {"file_owner": {}, "dependencies": {}}
    assert fold_nested_images(comps, extra, lambda p: "same") == comps
