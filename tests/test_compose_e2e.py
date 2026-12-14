"""End-to-end composition checks on small synthetic images (tar rootfs, carved streams)."""

from __future__ import annotations

import gzip
import io
import lzma
import os
import struct
import tarfile
from pathlib import Path

import pytest

from firmbom.analyze.rules.index import _bounded
from firmbom.compose.compose import _app_dir, hint_in_name
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.compression import Gzip, LzmaAlone
from firmbom.scan import scan


def _tar(path: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))


def _binary(text: bytes, size: int = 8192) -> bytes:
    """Non-text bytes (not identified as a script) carrying ``text`` as a string."""
    pad = bytes((i * 37 + 11) % 256 | 0x80 for i in range(size))
    return pad[:1000] + b"\x00" + text + b"\x00" + pad[1000:]


def _rootfs(tmp_path: Path, extra: dict[str, bytes]) -> Path:
    owned = {f"/usr/share/foo/f{i}.dat": b"data %d\n" % i for i in range(30)}
    owned["/usr/bin/foo"] = _binary(b"GCC: (OpenWrt GCC 12.3.0) 12.3.0")
    files = {
        "/etc/os-release": b'NAME="OpenWrt"\nVERSION_ID="23.05.5"\nID="openwrt"\n',
        "/usr/lib/opkg/status": b"Package: foo\nVersion: 1.2.3-1\nStatus: install user installed\n"
                                b"Architecture: mips\n\n",
        "/usr/lib/opkg/info/foo.list": "".join(p + "\n" for p in owned).encode(),
        "/usr/lib/opkg/info/foo.prerm": b"#!/bin/sh\nexit 0\n",
        **owned,
        **extra,
    }
    p = tmp_path / "rootfs.tar"
    _tar(p, files)
    return p


def _scan(tmp_path: Path, image: Path):
    return scan(image, tmp_path / "work", isolate=False)


def test_unowned_app_code_grouped_by_directory(tmp_path):
    img = _rootfs(tmp_path, {
        "/usr/lib/lua/luci/controller/acme/acme.lua": b"module('luci.controller.acme')\n",
        "/usr/lib/lua/luci/view/acme/door.htm": b"<%+header%>\n",
        "/etc/uci-defaults/99-tweak": b"#!/bin/sh\nuci commit\n",
    })
    res = _scan(tmp_path, img)
    names = {c.name: c for c in res.components}
    assert "acme" in names
    assert names["acme"].properties.get("firmbom:origin_basis") == "unattributed-files"
    assert len(names["acme"].files) == 2
    assert "info" not in names  # opkg maintainer scripts are package-manager state


def test_compiler_banner_is_a_property_not_a_component(tmp_path):
    res = _scan(tmp_path, _rootfs(tmp_path, {}))
    names = {c.name: c for c in res.components}
    assert "gcc" not in names
    assert "gcc 12.3.0" in names["foo"].properties.get("firmbom:compiler", "")


def _qnx_elf(info: dict[str, str]) -> bytes:
    """Minimal 32-bit LE ARM ELF with a QNX_info section (as written by QNX's usemsg)."""
    body = b"".join(f"{k}={v}".encode() + b"\n" for k, v in info.items()) + b"\0"
    shstr = b"\0QNX_info\0.shstrtab\0"
    data_off = 52
    shstr_off = data_off + len(body)
    sh_off = (shstr_off + len(shstr) + 3) & ~3
    ehdr = b"\x7fELF\x01\x01\x01" + b"\0" * 9 + struct.pack("<HHIIIIIHHHHHH", 2, 40, 1, 0, 0, sh_off, 0, 52, 0, 0,
                                                             40, 3, 2)
    sec = [struct.pack("<10I", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
           struct.pack("<10I", 1, 1, 0, 0, data_off, len(body), 0, 0, 1, 0),
           struct.pack("<10I", 10, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)]
    blob = ehdr + body + shstr
    return blob + b"\0" * (sh_off - len(blob)) + b"".join(sec)


def test_qnx_info_platform_and_vendor_binaries(tmp_path):
    stock = {"NAME": "libc.so", "DESCRIPTION": "C library", "VERSION": "6.5.0", "STATE": "stable",
             "HOST": "mainbuild", "USER": "builder", "TAGID": "89"}
    files = {
        "/proc/boot/libc.so.3": _qnx_elf(stock),
        "/proc/boot/io-pkt": _qnx_elf({**stock, "NAME": "io-pkt", "VERSION": "650SP1-3960"}),
        "/bin/ksh": _qnx_elf({**stock, "NAME": "ksh"}),
        "/sbin/acme-ctl": _qnx_elf({"NAME": "acme-ctl", "DESCRIPTION": "Acme board control",
                                    "DATE": "2022/04/20", "STATE": "Experimental", "HOST": "acmebuild7"}),
    }
    img = tmp_path / "qnx.tar"
    _tar(img, files)
    res = _scan(tmp_path, img)
    names = {c.name: c for c in res.components}
    os_c = names["qnx-neutrino"]
    # "650SP1-3960" names the service pack of the 6.5.0 release: NVD keeps it in the CPE update field
    assert os_c.version == "6.5.0SP1" and os_c.type == "operating-system" and len(os_c.files) == 3
    assert os_c.cpe.startswith("cpe:2.3:o:blackberry:qnx_neutrino_rtos:6.5.0:sp1:")
    assert "650SP1-3960" in os_c.properties["firmbom:qnx_component_versions"]
    acme = names["acme-ctl"]
    assert acme.description == "Acme board control" and acme.properties["firmbom:qnx_host"] == "acmebuild7"
    assert res.coverage["executables_identified"] == 4


def test_qnx_product_lines_and_ports_leave_the_platform(tmp_path):
    """TAGID binaries of QNX's product lines are components of their own (multimedia with its "Media X.Y.Z"
    release, io-pkt with the platform's); a third-party port QNX built (a ksh stating "PD KSH v5.2.14") belongs to
    its project, which records that the platform's build system built it."""
    core = {"NAME": "libc.so", "DESCRIPTION": "C library", "VERSION": "6.5.0", "TAGID": "650SP1-166"}
    files = {
        "/proc/boot/libc.so.3": _qnx_elf(core),
        "/usr/lib/libmm.so.1": _qnx_elf({"NAME": "libmm.so", "VERSION": "Media 1.0.72", "TAGID": "9999@846801"}),
        "/usr/lib/libmmx.so.1": _qnx_elf({"NAME": "libmmx.so", "VERSION": "Media 1.0.72", "TAGID": "9999@846801"}),
        "/sbin/io-pkt-v4": _qnx_elf({"NAME": "io-pkt-v4", "VERSION": "1935", "TAGID": "PSP_networking_br700"}),
        "/bin/ksh": _qnx_elf({**core, "NAME": "ksh", "VERSION": "650-316", "TAGID": "5015"})
        + b"\0@(#)PD KSH v5.2.14 99/07/13.2\0",
    }
    img = tmp_path / "qnx.tar"
    _tar(img, files)
    res = _scan(tmp_path, img)
    by = {c.name: c for c in res.components}
    assert [c.name for c in res.components].count("qnx-neutrino") == 1
    os_c = by["qnx-neutrino"]
    assert os_c.version == "6.5.0SP1" and [f.rsplit("/", 1)[-1] for f in os_c.files] == ["libc.so.3"]
    assert "firmbom:yields_to_identified" not in os_c.properties
    mm = by["qnx-multimedia"]
    assert mm.version == "1.0.72" and len(mm.files) == 2 and mm.supplier == "BlackBerry QNX"
    assert by["qnx-io-pkt"].version == "6.5.0SP1" and by["qnx-io-pkt"].files[0].endswith("/sbin/io-pkt-v4")
    ksh = by["pdksh"]
    assert ksh.version == "5.2.14" and ksh.files[0].endswith("/bin/ksh")
    assert ksh.properties["firmbom:built_by"] == "qnx-neutrino" and "firmbom:embedded_in" not in ksh.properties


def test_series_version_folds_into_the_full_release():
    from firmbom.compose.compose import _note_series, _series_only
    from firmbom.model import Candidate
    c = Candidate(name="qnx-neutrino", version="6", properties={"firmbom:version_basis": "C library soname (SDP 6 series)"})
    assert _series_only(c) and not _series_only(Candidate(name="x", version="6"))
    _note_series(c)
    assert c.version is None and c.properties == {"firmbom:release_series": "6"}


def test_service_pack_goes_to_the_cpe_update_field():
    from firmbom.compose.compose import _SERVICE_PACK
    assert _SERVICE_PACK.match("6.5.0SP1").groups() == ("6.5.0", "SP1")
    assert _SERVICE_PACK.match("6.5.0-sp2").groups() == ("6.5.0", "sp2")
    assert _SERVICE_PACK.match("6.5.0") is None and _SERVICE_PACK.match("SP1") is None


def test_outputs_are_byte_reproducible(tmp_path):
    import subprocess
    import sys
    img = _rootfs(tmp_path, {"/usr/lib/lua/luci/controller/acme/acme.lua": b"x\n"})
    outs = []
    for seed in ("1", "4242"):
        out = tmp_path / f"out{seed}"
        env = dict(os.environ, PYTHONHASHSEED=seed)
        env.pop("SOURCE_DATE_EPOCH", None)
        subprocess.run([sys.executable, "-m", "firmbom.cli", "scan", str(img), "-o", str(out),
                        "-w", str(tmp_path / f"w{seed}"), "-f", "all"], env=env, check=True, capture_output=True)
        outs.append(out)
    for f in sorted(p.name for p in outs[0].iterdir()):
        assert (outs[0] / f).read_bytes() == (outs[1] / f).read_bytes(), f


def test_app_dir():
    assert _app_dir("/usr/lib/lua/luci/controller/acme/x.lua") == "acme"
    assert _app_dir("/usr/lib/python3.11/site-packages/requests/api.py") == "requests"
    assert _app_dir("/etc/init.d/foo") is None
    assert _app_dir("/www/cgi-bin/x.cgi") is None


@pytest.mark.parametrize("hint,base,want", [
    ("tx", "context.so", False), ("tx", "tx_thread.o", True), ("tx", "tx2", True),
    ("ip", "zip", False), ("ip", "ip", True), ("libssl", "libssl.so.3", True), ("ff", "ff.bin", True),
])
def test_short_hints_match_tokens(hint, base, want):
    assert hint_in_name(hint, base) is want


@pytest.mark.parametrize("text,word,want", [
    ("nf_open", "f_open", False), ("f_open", "f_open", True), ("x f_open(", "f_open", True),
    ("IRQ_RXIDLE", "IDLE", False), ("IDLE0", "IDLE", True), ("IDLEx", "IDLE", False),
    ("esp_timer_create", "esp_timer", True), ("ble_freertos_pool", "_freertos_", True),
])
def test_marker_boundaries(text, word, want):
    i = text.find(word)
    assert _bounded(text, i, i + len(word), word) is want


def test_measure_finds_stream_end(tmp_path):
    payload = os.urandom(1 << 16)
    gz = gzip.compress(payload)
    p = tmp_path / "x.bin"
    p.write_bytes(gz + b"TRAILER" * 100)
    with open(p, "rb") as f:
        assert Gzip().measure(f, 0, p.stat().st_size) == len(gz)
    lz = lzma.compress(payload, format=lzma.FORMAT_ALONE)
    p.write_bytes(lz + b"\x00" * 5000)
    with open(p, "rb") as f:
        assert LzmaAlone().measure(f, 0, p.stat().st_size) == len(lz)


def test_carve_measures_unknown_length_streams(tmp_path):
    # A stream followed by other magics gets its real length, so magics that happen to occur inside
    # its compressed bytes (seen on real kernels: "070701" inside an LZMA kernel) cannot cut it short.
    gz = gzip.compress(b"Linux version 9.9.9 (builder@host) #1 SMP\n" + os.urandom(200_000))
    blob = b"\xff" * 4096 + gz + b"\xff" * 4096 + gzip.compress(b"second stream " * 1000)
    p = tmp_path / "fw.bin"
    p.write_bytes(blob)
    ex = Extractor(tmp_path / "w", isolate=False)
    ms = ex.carve(p, p.stat().st_size)
    gzs = [m for m in ms if m.fmt == "gzip"]
    assert gzs and gzs[0].offset == 4096 and gzs[0].length == len(gz)


def test_qnx_release_ignores_subproduct_versions(tmp_path):
    stock = {"NAME": "x", "DESCRIPTION": "d", "STATE": "stable", "TAGID": "1"}
    files = {f"/bin/m{i}": _qnx_elf({**stock, "NAME": f"m{i}", "VERSION": "Media 1.0.72"}) for i in range(3)}
    files["/bin/ksh"] = _qnx_elf({**stock, "NAME": "ksh", "VERSION": "6.5.0SP1"})
    files["/usr/lib/nav.so"] = _qnx_elf({"NAME": "nav.so", "VERSION": "9.32.7.", "DESCRIPTION": "nav"})
    img = tmp_path / "q.tar"
    _tar(img, files)
    names = {c.name: c for c in _scan(tmp_path, img).components}
    assert names["qnx-neutrino"].version == "6.5.0SP1"
    assert names["nav"].version == "9.32.7"


def test_media_encoder_tags_are_not_components(tmp_path):
    img = _rootfs(tmp_path, {"/usr/share/video/intro.mp4": _binary(b"Lavf57.73.100"),
                             "/usr/share/music/a.mp3": _binary(b"LAME3.100")})
    names = {c.name for c in _scan(tmp_path, img).components}
    assert "ffmpeg" not in names and "lame" not in names


def _kconfig(version: str) -> bytes:
    lines = ["#", "# Automatically generated file; DO NOT EDIT.", f"# Linux/arm {version} Kernel Configuration", "#"]
    lines += [f"CONFIG_OPT{i}=y" for i in range(30)]
    lines += ["CONFIG_MODULES=y", "CONFIG_STRICT_KERNEL_RWX=y", "# CONFIG_RANDOMIZE_BASE is not set",
              "CONFIG_USB=m", 'CONFIG_LOCALVERSION=""']
    return ("\n".join(lines) + "\n").encode()


def test_kernel_config_embedded_and_text(tmp_path):
    cfg = _kconfig("5.10.1")
    kernel = _binary(b"Linux version 5.10.1 (builder@host) (gcc 10.2) #1 SMP PREEMPT", 300_000)
    kernel = kernel[:5000] + b"IKCFG_ST" + gzip.compress(cfg) + b"IKCFG_ED" + kernel[5000:]
    img = tmp_path / "k.tar"
    _tar(img, {"/boot/vmlinux.bin": kernel})
    names = {c.name: c for c in _scan(tmp_path, img).components}
    k = names["linux_kernel"]
    assert k.version == "5.10.1"
    assert k.properties["firmbom:kernel_config_version"] == "5.10.1"
    sec = k.properties["firmbom:kernel_security_options"]
    assert "CONFIG_STRICT_KERNEL_RWX=y" in sec and "CONFIG_RANDOMIZE_BASE=n" in sec and "CONFIG_USB=m" in sec
    assert k.properties["firmbom:kernel_config"].startswith("k.tar/boot/vmlinux.bin")


def test_ikconfig_found_without_carving(tmp_path):
    from firmbom.analyze.detectors.kernel_config import find_ikconfig, parse_config
    cfg = _kconfig("4.19.0")
    p = tmp_path / "Image"
    p.write_bytes(b"\0" * 1000 + b"IKCFG_ST" + gzip.compress(cfg) + b"IKCFG_ED" + b"\0" * 1000)
    (off, text, intact), = find_ikconfig(p)
    assert intact
    assert off == 1000 and parse_config(text.decode())["version"] == "4.19.0"


def _ar(members: dict[str, bytes]) -> bytes:
    out = b"!<arch>\n"
    for name, data in members.items():
        hdr = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode()
        out += hdr + data + (b"\n" if len(data) % 2 else b"")
    return out


def test_unowned_static_library_members_form_one_component(tmp_path):
    objs = {f"m{i}.o": _qnx_elf({"X": str(i)}) + bytes([i]) for i in range(5)}
    img = tmp_path / "a.tar"
    _tar(img, {"/usr/lib/libacme.a": _ar(objs)})
    comps = _scan(tmp_path, img).components
    acme = [c for c in comps if c.name == "libacme"]
    assert len(acme) == 1 and acme[0].properties["firmbom:grouping"] == "static-library"
    assert not [c for c in comps if c.name.startswith("m") and c.name[1:].isdigit()]


def test_binary_hardening_property(tmp_path):
    from firmbom.analyze.elf import elf_facts
    fx = Path(__file__).parent / "fixtures" / "binfmt" / "tinyexe"
    h = elf_facts(fx)["hardening"]
    assert h == {"nx": True, "pie": True, "relro": "full", "canary": False, "fortify": True,
                 "textrel": False, "static": False, "cet_ibt": True, "cet_shstk": True}  # built with CET
    img = _rootfs(tmp_path, {"/usr/bin/tinyexe": fx.read_bytes()})
    comps = _scan(tmp_path, img).components
    owner = [c for c in comps if any(f.endswith("/usr/bin/tinyexe") for f in c.files)]
    assert owner and owner[0].properties["firmbom:binary_hardening"].startswith("NX 1/1, PIE 1/1, RELRO full 1/1")


def test_license_files_shipped_in_image(tmp_path):
    status = (b"Package: foo\nVersion: 1.0-1\nStatus: install ok installed\nArchitecture: mips\n\n"
              b"Package: libbar\nVersion: 2.0-1\nLicense: MIT\nStatus: install ok installed\nArchitecture: mips\n\n")
    gpl = (b"GNU GENERAL PUBLIC LICENSE\n Version 2, June 1991\n...\nEND OF TERMS AND CONDITIONS\n"
           b"How to Apply These Terms to Your New Programs\n (at your option) any later version.\n"
           b"    Copyright (C) <year>  <name of author>\n")
    img = tmp_path / "fw.tar"
    _tar(img, {"/usr/lib/opkg/status": status,
               "/usr/share/licenses/foo/COPYING": b" * Copyright (c) 2001-2024 Foo Developers\n" + gpl,
               "/usr/share/licenses/bar/LICENSE.txt": gpl})
    res = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in res.components}
    assert by["foo"].licenses == ["GPL-2.0-only"]
    assert by["foo"].copyright == ["Copyright (c) 2001-2024 Foo Developers"]  # the template line is not one
    assert by["libbar"].copyright == []
    from firmbom.output.cyclonedx import component_json
    assert component_json(by["foo"])["copyright"] == "Copyright (c) 2001-2024 Foo Developers"
    assert by["foo"].properties["firmbom:license_file"].endswith("/usr/share/licenses/foo/COPYING")
    assert by["libbar"].licenses == ["MIT"]
    assert by["libbar"].properties["firmbom:license_file_licenses"] == "GPL-2.0-only"


def test_package_cpes_by_recipe_and_name(tmp_path):
    def pkg(name, version, source=None):
        return (f"Package: {name}\nVersion: {version}\n" + (f"Source: {source}\n" if source else "") +
                "Status: install ok installed\nArchitecture: mips\n\n").encode()
    status = (pkg("dropbear", "2022.83-1", "package/network/services/dropbear") +
              pkg("hostapd-common", "2023.09-1", "package/network/services/hostapd") +
              pkg("kmod-usb-core", "5.15.137-1", "package/kernel/linux") +
              pkg("kernel-module-8192eu-5.10.110", "1.0-r0", "rtl8192eu.bb") +
              pkg("libpcre2-8", "10.42-r0", "libpcre2_10.42.bb") +
              pkg("libc", "1.2.4-1", "toolchain") +
              pkg("acme-tool", "1.0-1"))
    img = tmp_path / "fw.tar"
    _tar(img, {"/usr/lib/opkg/status": status, "/etc/hostname": b"x\n"})
    by = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components}
    assert by["dropbear"].cpe == "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2022.83:*:*:*:*:*:*:*"
    assert by["dropbear"].properties["firmbom:cpe_basis"] == "package-name"
    assert by["hostapd-common"].cpe.startswith("cpe:2.3:a:w1.fi:hostapd:2023.09:")
    assert by["kmod-usb-core"].cpe.startswith("cpe:2.3:o:linux:linux_kernel:5.15.137:")  # NVD: an OS
    assert by["kernel-module-8192eu-5.10.110"].cpe is None  # an out-of-tree driver recipe is not the kernel
    assert by["libpcre2-8"].cpe.startswith("cpe:2.3:a:pcre:pcre2:10.42:")
    assert by["libc"].cpe is None  # glibc, musl or uClibc: ambiguous
    assert by["acme-tool"].cpe is None


def test_dual_licence_expression_is_open_source():
    from firmbom.analyze.detectors._util import classify_origin
    assert classify_origin(["(The-Qt-Company-Commercial | GPL-3.0-only) & Apache-2.0"]) == "open-source"
    assert classify_origin(["MIT & Proprietary"]) == "proprietary"
    assert classify_origin(["GPL-2.0-or-later"]) == "open-source"
    assert classify_origin(["CLOSED"]) == "proprietary"


def test_known_project_without_cpe_keeps_its_abi_number():
    """libnftnl.so.11.6.0 is libnftnl 1.2.6: an open-source signature project counts as known even when NVD has no
    CPE for it, so its real-name number is the ABI version, not the release."""
    from firmbom.compose.compose import _known_project
    assert _known_project("libnftnl") and _known_project("libmnl")
    assert not _known_project("libacmevendor")


def test_unattributed_naming_details():
    from firmbom.compose.compose import Composer
    assert Composer._guess_version("libpython", ["libpython3.12.so.1.0"]) is None
    assert Composer._guess_version("canhw", ["canhw version 2.4.1"]) == "2.4.1"
    assert Composer._guess_version("tool", ["tool v1.2.3-rc1 ready"]) == "1.2.3-rc1"
    assert Composer._guess_version("acmed", ["acmed 5.12.0.git, http://acme.example/"]) == "5.12.0"
    assert Composer._guess_version("libacme", ["libacme3.12.so"]) is None
    assert Composer._guess_version("libacme", ["libacme3.12.gitignore"]) is None
    # a comparison names a spec level, changelog prose an older release
    assert Composer._guess_version("acmmc", ["only on devices >= ACMMC 4.5 %s"]) is None
    assert Composer._guess_version("acpen", ["Acpen 0.26.0 removed the delayed forward feature"]) is None
    # a program named after its protocol (apt's methods/http) states the protocol's version, not its own
    assert Composer._guess_version("http", ["GET %s HTTP/1.1\r\n"]) is None
    assert Composer._guess_version("ssh", ["SSH-2.0-%s"]) is None


def test_dated_build_directory_is_not_split_into_source_and_version():
    from firmbom.compose.compose import _OWRT_BUILD_DIR
    s = "-ffile-prefix-map=/b/sdk/build_dir/target-x86_64_musl/acmetv-2023-06-05=acmetv-2023-06-05"
    assert [m.groups() for m in _OWRT_BUILD_DIR.finditer(s)] == [("acmetv", "2023-06-05")]
    s = "/b/sdk/build_dir/target-x86_64_musl/acme-recursor-4.9.9/src/x.c"
    assert [m.groups() for m in _OWRT_BUILD_DIR.finditer(s)] == [("acme-recursor", "4.9.9")]


def test_firmware_directory_blobs_are_listed(tmp_path):
    blob = bytes(range(256)) * 40
    img = tmp_path / "fw.tar"
    _tar(img, {"/lib/firmware/brcm/brcmfmac43455-sdio.bin": blob + b"wl0: Broadcom BCM4345 802.11 Wireless Controller 7.45.234",
               "/lib/firmware/brcm/brcmfmac43455-sdio.clm_blob": blob[:999],
               "/lib/firmware/regulatory.db": blob[:500],
               "/lib/firmware/WHENCE": b"File: brcm/...\nLicence: Redistributable.\n",
               "/vendor/firmware/venus.mdt": blob[:300], "/vendor/firmware/venus.b00": blob[:700],
               "/vendor/firmware/modem.b01": blob + b"QC_IMAGE_VERSION_STRING=MPSS.HI.2.0.c3-00123-X-1\0"})
    res = scan(img, tmp_path / "w", isolate=False)
    fw = {c.name: c for c in res.components if c.properties.get("firmbom:grouping") == "firmware-directory"}
    assert set(fw) == {"brcm", "regulatory", "venus"}
    assert fw["brcm"].type == "firmware" and len(fw["brcm"].files) == 2
    assert len(fw["venus"].files) == 2
    q = [c for c in res.components if c.name == "qualcomm-firmware-image"]  # identified: owns the modem image
    assert q and q[0].version == "MPSS.HI.2.0.c3-00123-X-1" and q[0].files[0].endswith("modem.b01")


@pytest.mark.parametrize("packaged", [False, True])
def test_busybox_applets(tmp_path, packaged):
    bb = b"\x7fELF" + bytes(200) + b"BusyBox v1.36.1 (2024-01-01 00:00:00 UTC) multi-call binary.\0" + bytes(200)
    img = tmp_path / "fw.tar"
    with tarfile.open(img, "w") as tf:
        entries = {"bin/busybox": bb}
        if packaged:
            entries["usr/lib/opkg/status"] = (b"Package: busybox\nVersion: 1.36.1-1\nStatus: install ok installed\n"
                                              b"Architecture: mips\n\n")
            entries["usr/lib/opkg/info/busybox.list"] = b"/bin/busybox\n"
        for name, data in entries.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        for link, target in (("bin/ls", "busybox"), ("sbin/udhcpc", "../bin/busybox"), ("bin/sh", "/bin/busybox"),
                             ("usr/bin/other", "../../bin/ls.real")):
            ti = tarfile.TarInfo(link)
            ti.type = tarfile.SYMTYPE
            ti.linkname = target
            tf.addfile(ti)
    res = scan(img, tmp_path / "w", isolate=False)
    bbs = [c for c in res.components if c.name == "busybox"]
    assert len(bbs) == 1
    assert bbs[0].properties["firmbom:busybox_applets"] == "ls sh udhcpc"
    assert bbs[0].properties["firmbom:busybox_applet_count"] == "3"


def test_kernel_config_facts_survive_merge_into_package(tmp_path):
    cfg = "# Linux/arm64 5.10.110 Kernel Configuration\n" + "".join(f"CONFIG_OPT{i}=y\n" for i in range(30)) + \
          "CONFIG_MODULES=y\n# CONFIG_DEVMEM is not set\n"
    status = b"Package: kernel\nVersion: 5.10.110-1\nStatus: install ok installed\nArchitecture: arm\n\n"
    img = tmp_path / "fw.tar"
    _tar(img, {"/usr/lib/opkg/status": status, "/boot/config-5.10.110": cfg.encode()})
    res = scan(img, tmp_path / "w", isolate=False)
    kern = [c for c in res.components if "firmbom:kernel_config" in c.properties]
    assert len(kern) == 1 and kern[0].name == "kernel"
    assert "CONFIG_DEVMEM=n" in kern[0].properties["firmbom:kernel_security_options"]


def test_android_vendor_patch_level(tmp_path):
    img = tmp_path / "fw.tar"
    _tar(img, {"/system/build.prop": b"ro.build.version.release=13\nro.build.version.security_patch=2023-05-01\n"
                                     b"ro.build.fingerprint=acme/dev/dev:13/TQ2A/1:user/release-keys\n",
               "/vendor/build.prop": b"ro.vendor.build.security_patch=2022-11-05\n"
                                     b"ro.vendor.build.fingerprint=acme/dev/dev:13/TQ2A/1:user/release-keys\n"})
    res = scan(img, tmp_path / "w", isolate=False)
    android = [c for c in res.components if c.name == "android"]
    assert len(android) == 1 and android[0].version == "13"
    assert android[0].properties["firmbom:security_patch"] == "2023-05-01"
    assert android[0].properties["firmbom:vendor_security_patch"] == "2022-11-05"


def test_deprecation_note_names_an_older_release():
    """"(Deprecated NumPy 1.23)" in numpy's own module names when something was deprecated, not the release."""
    from firmbom.compose.compose import Composer
    assert Composer._guess_version("numpy", ["is deprecated.  (Deprecated NumPy 1.23)"]) is None
    assert Composer._guess_version("acmed", ["acmed 2.1 removed this option"]) is None

def test_addresses_and_placeholders_are_not_releases():
    """A usage text's address ("iaxmodem 127.0.0.1", "nbtscan 192.168.1.25-137") and the 0.0.0 placeholder are
    no release; Windows' 10.0.x.y and a four-part 0.86.0.68 are."""
    from firmbom.compose.compose import Composer, _not_a_release
    assert Composer._guess_version("iaxmodem", ["usage: iaxmodem 127.0.0.1"]) is None
    assert Composer._guess_version("nbtscan", ["\tnbtscan 192.168.1.25-137"]) is None
    assert Composer._guess_version("nbtscan", ["nbtscan 192.168.1.25-137", "nbtscan 1.7.2"]) == "1.7.2"
    assert _not_a_release("0.0.0") and _not_a_release("v0.0.0")
    assert not _not_a_release("10.0.19041.1") and not _not_a_release("0.86.0.68") and not _not_a_release("0.0.1")

def test_qml_import_version_is_no_release():
    from firmbom.compose.compose import Composer
    # "import org.acme.acmeview 1.0" in a Qt Quick program's compiled QML is the module's API version
    strs = ["import QtQuick 2.15", "import org.acme.acmeview 1.0 as View", "import acmeview 1.0",
            "acmeview 4.2.7 ready"]
    assert Composer._guess_version("acmeview", strs) == "4.2.7"
    assert Composer._guess_version("acmeview", strs[:3]) is None