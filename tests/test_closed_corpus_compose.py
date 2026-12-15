"""Compose behaviours found on the closed-source vendor corpus (bench/closed-source)."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar

_ELF = b"\x7fELF\x01\x01\x01" + bytes(9) + b"\x02\x00\x08\x00" + bytes(36)


def _tgz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _ar(members: dict[str, bytes]) -> bytes:
    out = b"!<arch>\n"
    for name, data in members.items():
        out += f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode() + data
        if len(data) % 2:
            out += b"\n"
    return out


_FIXMOD = Path(__file__).parent / "fixtures" / "binfmt" / "fixmod.ko"


def test_out_of_tree_module_and_its_project_signature_are_one(tmp_path: Path):
    """Netgear's lctserial.ko: modinfo "version=v0.03" (kmod-lctserial) and the Longcheer driver banner
    "v0.03: Longcheer usb modem driver" are one component, the project's, at release 0.03."""
    ko = _FIXMOD.read_bytes()
    author = b"author=firmbom fixture"
    ko = ko.replace(author, b"version=v0.03".ljust(len(author), b"\0"))
    ko += b"\0v0.03: Longcheer usb modem driver\0" + bytes(32)
    img = tmp_path / "fw.tar"
    _tar(img, {"/lib/modules/lctserial.ko": ko})
    r = scan(img, tmp_path / "w", isolate=False)
    named = sorted((c.name, c.version) for c in r.components if "lctserial" in c.name or "fixmod" in c.name)
    assert named == [("longcheer-lctserial", "0.03")], [(c.name, c.version) for c in r.components]


def test_driver_signature_in_a_module_the_kernel_tree_builds_is_the_kernel(tmp_path: Path):
    """WireGuard is mainline since 5.6: an intree=Y wireguard.ko printing "WireGuard 1.0.0 loaded" is the
    kernel's, not the out-of-tree wireguard-linux-compat module."""
    ko = _FIXMOD.read_bytes()
    for old, new in ((b"author=firmbom fixture", b"intree=Y"), (b"description=fixture module", b"name=wireguard"),
                     (b"name=fixmod", b"zzzz=fixmod")):
        ko = ko.replace(old, new.ljust(len(old), b"\0"))
    ko += b"\0wireguard: WireGuard 1.0.0 loaded. See www.wireguard.com for information.\0" + bytes(32)
    img = tmp_path / "fw.tar"
    _tar(img, {"/lib/modules/6.1.0/kernel/drivers/net/wireguard/wireguard.ko": ko})
    r = scan(img, tmp_path / "w", isolate=False)
    assert not [c for c in r.components if "wireguard" in c.name], [(c.name, c.version) for c in r.components]


def test_driver_signature_built_into_a_kernel_image_is_the_kernel():
    """Teltonika RUTOS: WireGuard built into a 5.15 kernel image ("WireGuard 1.0.0 loaded" beside "Linux version
    5.15.200") is mainline WireGuard; inside a 4.9 kernel it is the out-of-tree build."""
    from firmbom.analyze.detectors.signature_scan import _built_in_tree_driver
    from firmbom.analyze.rules.index import get_database
    sig = get_database().signatures["wireguard_linux"]
    assert _built_in_tree_driver(sig, "5.15.200")
    assert not _built_in_tree_driver(sig, "4.9.337")
    assert not _built_in_tree_driver(get_database().signatures["openssl"], "5.15.200")


def test_release_file_beside_the_programs(tmp_path: Path):
    """Netgear's Bitdefender bundle states its vulnerability-assessment release only in va/bin/version.txt."""
    main = _ELF + b"\0./cveclq.so\0Failed to initialize cveclq\0Unitializing cveclq\0" + bytes(64)
    img = tmp_path / "fw.tar"
    _tar(img, {"/opt/bitdefender/va/bin/main": main, "/opt/bitdefender/va/bin/version.txt": b"1.0.0.15\n"})
    r = scan(img, tmp_path / "w", isolate=False)
    assert [(c.name, c.version) for c in r.components if c.name == "bitdefender-va"] == [("bitdefender-va", "1.0.0.15")]
    # without the program the file is nobody's release
    img2 = tmp_path / "fw2.tar"
    _tar(img2, {"/opt/x/va/bin/version.txt": b"1.0.0.15\n"})
    r2 = scan(img2, tmp_path / "w2", isolate=False)
    assert not [c for c in r2.components if c.name == "bitdefender-va"]


def test_two_builds_of_a_c_library_by_loader_series(tmp_path: Path):
    """Netgear: the router's uClibc (ld-uClibc.so.0) beside Bitdefender's uClibc-ng 1.0.22 (ld-uClibc.so.1):
    the router's loader and libc are not files of the 1.0.22 build."""
    from test_unresolved_needed import elf_needing
    img = tmp_path / "fw.tar"
    _tar(img, {
        "/opt/bd/lib/ld-uClibc-1.0.22.so": elf_needing(soname="ld-uClibc.so.1") + b"\0uClibc-1.0.22\0",
        "/opt/bd/lib/libuClibc-1.0.22.so": elf_needing("ld-uClibc.so.1", soname="libc.so.0"),
        "/lib/ld-uClibc.so.0": elf_needing(soname="ld-uClibc.so.0"),
        "/lib/libc.so.0": elf_needing("ld-uClibc.so.0", soname="libc.so.0"),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    ng = [c for c in r.components if c.name == "uclibc" and c.version == "1.0.22"]
    assert len(ng) == 1, [(c.name, c.version, c.files) for c in r.components]
    names = {f.rsplit("/", 1)[-1] for f in ng[0].files}
    assert {"ld-uClibc-1.0.22.so", "libuClibc-1.0.22.so"} <= names
    assert not names & {"ld-uClibc.so.0", "libc.so.0"}


def test_release_named_libraries_are_their_own_build(tmp_path: Path):
    """ASUS: the system's uClibc (lib/libc.so.0, no release anywhere) and an add-on package's uClibc installed as
    libuClibc-0.9.28.so, ld-uClibc-0.9.28.so ...: two builds of the same loader series, the second at 0.9.28;
    each loader joins the build in its own directory."""
    from test_autosar_bsw import _elf
    from test_unresolved_needed import elf_needing
    api = ["__uClibc_main", "__uClibc_init", "__uClibc_fini", "__uclibc_progname"]
    img = tmp_path / "fw.tar"
    _tar(img, {
        "/lib/libc.so.0": _elf(api) + b"system",
        "/lib/ld-uClibc.so.0": elf_needing(soname="ld-uClibc.so.0") + b"system",
        "/opt/lib/libuClibc-0.9.28.so": _elf(api) + b"addon",
        "/opt/lib/ld-uClibc-0.9.28.so": elf_needing(soname="ld-uClibc.so.0") + b"addon",
        "/opt/lib/libm-0.9.28.so": elf_needing("libc.so.0", soname="libm.so.0") + b"addon",
    })
    r = scan(img, tmp_path / "w", isolate=False)
    builds = {c.version: {f.rsplit("/", 1)[-1] for f in c.files} for c in r.components if c.name == "uclibc"}
    assert set(builds) == {None, "0.9.28"}, [(c.name, c.version, c.files) for c in r.components]
    assert builds["0.9.28"] == {"libuClibc-0.9.28.so", "ld-uClibc-0.9.28.so", "libm-0.9.28.so"}
    assert builds[None] == {"libc.so.0", "ld-uClibc.so.0"}


def test_loader_named_for_the_release_does_not_hide_the_libraries_release(tmp_path: Path):
    """AVM FRITZ!Box 3490: an add-on's uClibc-ng installed as libuClibc-1.0.31.so and ld-uClibc-1.0.31.so, with no
    release string inside: the group takes 1.0.31 from the file names, the loader's name (no "lib" prefix)
    included."""
    from test_autosar_bsw import _elf
    from test_unresolved_needed import elf_needing
    img = tmp_path / "fw.tar"
    _tar(img, {  # one exported name only (the signature needs two), so the project is known by its file names
        "/lib/libuClibc-1.0.31.so": _elf(["__uClibc_main"]) + b"ng",
        "/lib/ld-uClibc-1.0.31.so": elf_needing(soname="ld-uClibc.so.1") + b"ng",
    })
    r = scan(img, tmp_path / "w", isolate=False)
    got = sorted((c.name, c.version) for c in r.components if c.name == "uclibc")
    assert got == [("uclibc", "1.0.31")], [(c.name, c.version, c.files) for c in r.components]


def test_toolchain_release_suffix_is_not_the_projects_release(tmp_path: Path):
    """DCS-932L: the Ralink SDK installs its libnvram as libnvram-0.9.28.so (its uClibc's release), beside the
    SDK's programs: no ralink-sdk-tools 0.9.28."""
    marks = b"\0%s %d: --> nvram_init %d\0nvram_env.c\0nvram_daemon_loop_time = %d\0ralink_init clear\0"
    img = tmp_path / "fw.tar"
    _tar(img, {"/bin/ralink_init": _ELF + marks + b"init" + bytes(64),
               "/lib/libnvram-0.9.28.so": _ELF + marks + b"lib" + bytes(64)})
    r = scan(img, tmp_path / "w", isolate=False)
    sdk = [(c.name, c.version) for c in r.components if c.name == "ralink-sdk-tools"]
    assert sdk == [("ralink-sdk-tools", None)], [(c.name, c.version, c.files) for c in r.components]


def test_renamed_vendor_package_is_the_project_it_holds(tmp_path: Path):
    """ASUS ships curl 7.24.0 as the ipk "asuslibcurl" 7.24.0-1: one component, curl's, naming the package."""
    lib = _ELF + b"\0libcurl/7.24.0\0curl_easy_init\0CURLOPT_URL\0" + bytes(256)
    ipk = _tgz({"./debian-binary": b"2.0\n", "./data.tar.gz": _tgz({"./opt/lib/libcurl.so.4.2.0": lib}),
                "./control.tar.gz": _tgz({"./control": b"Package: asuslibcurl\nVersion: 7.24.0-1\nArchitecture: arm\n"})})
    img = tmp_path / "fw.tar"
    _tar(img, {"/rom/asuslibcurl_7.24.0-1_arm.ipk": ipk})
    r = scan(img, tmp_path / "w", isolate=False)
    named = [(c.name, c.version) for c in r.components if "curl" in c.name.lower()]
    assert named == [("curl", "7.24.0")], named
    curl = next(c for c in r.components if c.name == "curl")
    assert curl.properties["firmbom:package_name"] == "asuslibcurl"
    assert curl.properties["firmbom:package_version"] == "7.24.0-1"


def test_archive_members_share_the_release_one_member_states(tmp_path: Path):
    """libcurl.a: version.o says "libcurl/7.36.0", url.o only carries curl's markers; one curl 7.36.0."""
    a = _ar({"version.o": _ELF + b"\0libcurl/7.36.0\0" + bytes(64),
             "url.o": _ELF + b"\0curl_easy_init\0CURLOPT_URL\0Curl_setopt\0" + bytes(64)})
    img = tmp_path / "fw.tar"
    _tar(img, {"/usr/lib/libcurl.a": a})
    r = scan(img, tmp_path / "w", isolate=False)
    named = [(c.name, c.version) for c in r.components if c.name == "curl"]
    assert named == [("curl", "7.36.0")], [(c.name, c.version, c.files) for c in r.components]


def test_a_path_two_packages_list_is_the_one_its_content_names(tmp_path: Path):
    """EdgeOS: Ubiquiti's busybox package lists /bin/sed as an applet link, Debian's sed lists /bin/sed too; the
    file is GNU sed, so the sed package takes it and no second "sed" appears embedded in busybox."""
    sed = _ELF + b"\0sed (GNU sed) 4.4\0" + bytes(256)
    bb = _ELF + b"\0BusyBox v1.27.2 (2019-01-01 00:00:00 UTC)\0" + bytes(256)
    status = (b"Package: busybox\nVersion: 1:1.27.2-ubnt1\nStatus: install ok installed\nArchitecture: mipsel\n\n"
              b"Package: sed\nVersion: 4.4-1\nStatus: install ok installed\nArchitecture: mipsel\n\n")
    img = tmp_path / "fw.tar"
    _tar(img, {"/var/lib/dpkg/status": status,
               "/var/lib/dpkg/info/busybox.list": b"/bin/busybox\n/bin/sed\n",
               "/var/lib/dpkg/info/sed.list": b"/bin/sed\n",
               "/bin/busybox": bb, "/bin/sed": sed})
    r = scan(img, tmp_path / "w", isolate=False)
    seds = [(c.name, c.version) for c in r.components if c.name == "sed"]
    assert seds == [("sed", "4.4-1")], [(c.name, c.version, c.files) for c in r.components]
    busybox = next(c for c in r.components if c.name == "busybox")
    assert not any(f.endswith("/bin/sed") for f in busybox.files)


def test_distro_package_of_a_language_library_is_one_component(tmp_path: Path):
    """Debian's python-beaker 1.8.1-1 ships Beaker-1.8.1.egg-info: one component, the Debian package's."""
    egg = "/usr/lib/python2.7/dist-packages/Beaker-1.8.1.egg-info/PKG-INFO"
    status = b"Package: python-beaker\nVersion: 1.8.1-1\nStatus: install ok installed\nArchitecture: all\n\n"
    img = tmp_path / "fw.tar"
    _tar(img, {"/var/lib/dpkg/status": status,
               "/var/lib/dpkg/info/python-beaker.list": (egg + "\n/usr/lib/python2.7/dist-packages/beaker/__init__.py\n").encode(),
               egg: b"Metadata-Version: 1.1\nName: Beaker\nVersion: 1.8.1\nSummary: A Session and Caching library\n",
               "/usr/lib/python2.7/dist-packages/beaker/__init__.py": b"__version__ = '1.8.1'\n"})
    r = scan(img, tmp_path / "w", isolate=False)
    named = [(c.name, c.version) for c in r.components if "beaker" in c.name.lower()]
    assert named == [("python-beaker", "1.8.1-1")], named
    pkg = next(c for c in r.components if c.name == "python-beaker")
    assert pkg.properties["firmbom:ecosystem_package"] == "pypi:Beaker@1.8.1"


def test_static_library_member_takes_the_archive_hint_and_siblings_join(tmp_path: Path):
    """liblzo2.a: lzo_util.o holds the bare "2.06" (lzo_version_string), lzo1x_1.o nothing: one lzo 2.06."""
    a = _ar({"lzo_util.o": _ELF + b"\0lzo_util.c\0" + b"2.06\0" + b"Aug 12 2011\0" + bytes(64),
             "lzo1x_1.o": _ELF + b"\0lzo1x_1.c\0" + bytes(64)})
    img = tmp_path / "fw.tar"
    _tar(img, {"/usr/local/lib/liblzo2.a": a})
    r = scan(img, tmp_path / "w", isolate=False)
    named = [(c.name, c.version) for c in r.components if "lzo" in c.name]
    assert named == [("lzo", "2.06")], [(c.name, c.version, c.files) for c in r.components]


def test_whole_unknown_blob_is_reported_unexplained_not_a_crash(tmp_path: Path):
    """ESP-AT's factory image: a partition of no known format has no gap record (the whole blob is the gap); the
    scan used to stop with KeyError 'gap_bytes' while building its image list."""
    import random

    rnd = random.Random(1)
    blob = tmp_path / "blob.bin"
    blob.write_bytes(bytes(rnd.getrandbits(8) for _ in range(300000)))
    r = scan(blob, tmp_path / "w", isolate=False)
    (img,) = [i for i in r.images if i["path"] == "blob.bin"]
    assert img["unexplained_bytes"] == 300000 and [tuple(g) for g in img["gaps"]] == [(0, 300000)]


def _modinfo_module(info: str, extra: bytes = b"") -> bytes:
    from test_i8_evidence import _elf
    return _elf({".modinfo": info.replace("\n", "\0").encode() + b"\0", ".gnu.linkonce.this_module": bytes(64),
                 ".rodata": extra})


def test_realtek_out_of_tree_wifi_modules_are_named_by_their_driver_project(tmp_path: Path):
    """ASUSTOR: Realtek's USB Wi-Fi drivers ship as 8188eu.ko, 88x2bu.ko: the projects rtl8188eu, rtl88x2bu at the
    driver's full release (the 88x2bu release is longer than 40 characters); other modules keep "kmod-"."""
    rtk = "author=Realtek Semiconductor Corp.\ndescription=Realtek Wireless Lan Driver\nlicense=GPL\n"
    vm = "vermagic=5.15.0 SMP mod_unload x86_64\n"
    img = tmp_path / "fw.tar"
    _tar(img, {
        "/lib/modules/5.15.0/8188eu.ko": _modinfo_module(f"version=v5.3.9_28540.20180627\n{rtk}{vm}name=8188eu"),
        "/lib/modules/5.15.0/88x2bu.ko": _modinfo_module(
            f"version=v5.13.1-20-gbd7c7eb9d.20210702_COEX20210316-18317b7b\n{rtk}{vm}name=88x2bu"),
        "/lib/modules/5.15.0/acme.ko": _modinfo_module(f"version=1.2.3\nauthor=Acme\nlicense=GPL\n{vm}name=acme"),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    named = {(c.name, c.version) for c in r.components}
    assert {("rtl8188eu", "5.3.9_28540.20180627"),
            # (the "_COEX..." tail is the Bluetooth coexistence module's version, not the driver's release)
            ("rtl88x2bu", "5.13.1-20-gbd7c7eb9d.20210702"),
            ("kmod-acme", "1.2.3")} <= named, named
    assert not [n for n, _ in named if n in ("kmod-8188eu", "kmod-88x2bu")]


def test_scst_modules_are_one_project():
    from firmbom.analyze.detectors.binary_meta import module_project
    for name in ("scst", "iscsi_scst", "scst_vdisk"):
        assert module_project(name, {"version": ["3.8.0"]})[0] == "scst"
    assert module_project("8188eu", {"version": ["v5.3.9"], "author": ["Acme"]}) is None
    assert module_project("r8169soc", {"version": ["1.3.5"]}) is None


def test_backported_driver_module_keeps_its_project(tmp_path: Path):
    """FRITZ!Box: AVM builds wireguard-linux-compat into its 4.9 tree (intree=Y) - the kernel gained WireGuard only
    in 5.6, so the module's "WireGuard 1.0.20211208 loaded" names the compat project, not the kernel."""
    from firmbom.core.kernel import backported
    assert backported("wireguard", "4.9.337") and not backported("wireguard", "5.10.0")
    # (MikroTik RouterOS) 5.6.3 lies between the table's 4.14 (no wireguard) and 5.10: unknown, so not a backport -
    # mainline gained WireGuard in 5.6
    assert not backported("wireguard", "5.6.3")
    assert not backported("tun", "4.9.337")
    ko = _modinfo_module("version=1.0.20211208\nintree=Y\nlicense=GPL v2\nvermagic=4.9.337 SMP mod_unload MIPS32_R2 "
                         "32BIT\nname=wireguard",
                         b"\0wireguard: WireGuard 1.0.20211208 loaded. See www.wireguard.com for information.\0")
    img = tmp_path / "fw.tar"
    _tar(img, {"/lib/modules/4.9.337/extra/wireguard.ko": ko})
    r = scan(img, tmp_path / "w", isolate=False)
    wg = [(c.name, c.version) for c in r.components if "wireguard" in c.name]
    assert ("wireguard-linux-compat", "1.0.20211208") in wg, [(c.name, c.version) for c in r.components]
