"""Releases an image states beside a component: a relocated opkg database, licence file names, source
directories recorded in binaries, a vendor's package around a project, a web library file's own header."""

from __future__ import annotations

import json
import re
from pathlib import Path

from firmbom.analyze.detectors import pkg_apk, pkg_opkg, pkg_rpm, web_assets
from firmbom.compose.comp import _Comp
from firmbom.compose.passes.releases import ReleaseReaders
from firmbom.compose.passes.stated import StatedReleases, _licence_entry
from firmbom.model import Evidence
from firmbom.scan import scan
from test_build_paths import _elf, _tar
from test_pkgdb import by_name, make_sqlite, rpm_blob, run, scan_dir

# PTXdist: tabs after the colons, its own URL as every package's Source
PTX_STATUS = ("Package:\tlibacme\nVersion:\t2.1.0\nSource: \thttp://www.ptxdist.org/\n"
              "Status: install ok installed\n\n")
PTX_CONF = ("dest\troot\t/\noption\tlock_file /run/lock/opkg.lock\n"
            "option status_file /opt/pkgdb/status\noption info_dir /opt/pkgdb/info\n")


def test_opkg_database_where_opkg_conf_puts_it(tmp_path: Path):
    tree = scan_dir(tmp_path, {
        "etc/opkg/opkg.conf": PTX_CONF,
        "opt/pkgdb/status": PTX_STATUS,
        "opt/pkgdb/info/libacme.list": "/usr/lib/libacme.so.2\n",
        "usr/lib/libacme.so.2": b"\x7fELF-acme",
    })
    c = by_name(run(pkg_opkg, tree))["libacme"]
    assert c.version == "2.1.0" and any(f.endswith("usr/lib/libacme.so.2") for f in c.files)
    assert "firmbom:source_package" not in c.properties  # a home page is no source package


def test_opkg_database_in_usr_share_and_at_another_destination(tmp_path: Path):
    tree = scan_dir(tmp_path, {
        "usr/share/opkg/status": PTX_STATUS,
        "etc/opkg.conf": "dest root /\ndest extra /mnt/extra\n",
        "mnt/extra/usr/lib/opkg/status": "Package: addon\nVersion: 3.4\nStatus: install ok installed\n",
        "bin/sh": b"sh",
    })
    assert {(c.name, c.version) for c in run(pkg_opkg, tree)} == {("libacme", "2.1.0"), ("addon", "3.4")}


def test_opkg_conf_paths_stay_inside_the_image(tmp_path: Path):
    (tmp_path / "status").write_text("Package: host\nVersion: 1\n", encoding="utf-8")
    tree = scan_dir(tmp_path, {"etc/opkg.conf": "option status_file ../../status\ndest up ../..\n", "bin/sh": b"sh"})
    assert run(pkg_opkg, tree) == []


def test_apk_database_under_usr(tmp_path: Path):
    tree = scan_dir(tmp_path, {"usr/lib/apk/db/installed": "P:acme\nV:1.2-r0\n\n", "bin/sh": b"sh",
                               "etc/hostname": "x"})
    assert [(c.name, c.version) for c in run(pkg_apk, tree)] == [("acme", "1.2-r0")]


def test_rpm_database_under_usr_share(tmp_path: Path):
    blob = make_sqlite(tmp_path / "src.sqlite", [rpm_blob("acmeos", "2.0", "1", files=("/usr/bin/acme",))])
    tree = scan_dir(tmp_path, {"usr/share/rpm/rpmdb.sqlite": blob, "usr/bin/acme": b"a"})
    assert [(c.name, c.version) for c in run(pkg_rpm, tree)] == [("acmeos", "2.0-1")]


HEADERS = {
    "lib/seajs/sea.js": "/*! Sea.js 3.0.3 | seajs.org/LICENSE.md */\n!function(a){}(this);",
    "lib/ztree/ztree.js": "\n/*\n * JQuery zTree core v3.5.29\n * http://treejs.cn/\n * Licensed: MIT License\n */\n",
    "plupload/plupload.min.js": "/**\n * Plupload - multi-runtime File Uploader\n * v2.1.0\n *\n"
                                " * Released under GPL License.\n */\n;(function(){})();",
    "layer/layer.js": "/*! layer-v3.1.1 MIT License */\n ;!function(e){}();",
}


def test_header_naming_its_own_file_states_the_release(tmp_path: Path):
    got = {}
    for rel, text in HEADERS.items():
        name, version, _lic, _off, _quote = web_assets.header_banner(rel, text)
        got[name] = version
    assert got == {"seajs": "3.0.3", "jquery-ztree": "3.5.29", "plupload": "2.1.0", "layer": "3.1.1"}
    found = run(web_assets, scan_dir(tmp_path, {f"www/{rel}": text for rel, text in HEADERS.items()}))
    assert {(c.name, c.version) for c in found} == set(got.items())


def test_cryptojs_header_inside_a_concatenated_script():
    for head in ("/*\nCryptoJS v3.1.2\ncode.google.com/p/crypto-js\n*/\nvar CryptoJS = CryptoJS || function () {};",
                 "/*CryptoJS v3.1.2*/\nvar CryptoJS=CryptoJS||function(u,p){}"):
        found = web_assets.library_constants("js/jquery.js", "var jQuery = 1;\n" + head)
        assert [(n, v) for n, v, *_ in found if n == "crypto-js"] == [("crypto-js", "3.1.2")], head


def test_a_module_of_jquery_ui_is_jquery_ui():
    text = "/*!\n * jQuery UI Widget 1.8.14\n * Licensed MIT license\n */\n"
    assert web_assets.header_banner("js/jquery.ui.widget.js", text)[:2] == ("jquery-ui", "1.8.14")


def test_a_header_about_something_else_states_nothing():
    for rel, text in (
            # a vendor's own script: no kept comment, no open-source licence
            ("www/login.js", "/* login 1.4.2\n * Copyright Acme Corp. All rights reserved.\n */\n"),
            # the header names another library than the file
            ("www/layer.js", "/** layui-v2.4.3 MIT License */\n"),
            # an application's own bundle, named as any application names it
            ("www/app.js", "/*! app 1.4.2 */\n"),
            # a licence's version is not a release
            ("www/apache.js", "/*! Apache License 2.0 */\n"),
            # not the file's header: a comment further down
            ("www/sea.js", "var x = 1;\n/*! Sea.js 3.0.3 */\n")):
        assert web_assets.header_banner(rel, text) is None, rel


def test_parenthesised_short_name_before_its_version():
    strs = ["Trick or Treat Daemon (acmed) version 1.5.3"]
    assert ReleaseReaders._guess_version("acmed", strs) == "1.5.3"


def test_bare_release_strings_of_the_signature_files():
    data = Path(__file__).resolve().parents[1] / "src" / "firmbom" / "data" / "signatures"

    def entry(shard: str, ident: str) -> dict:
        lines = (data / shard).read_text(encoding="utf-8").splitlines()
        return next(json.loads(x.rstrip(",")) for x in lines if x.startswith(f'{{"id": "{ident}"'))

    def reads(e: dict, file: str, string: str) -> str | None:
        if not any(re.fullmatch(p, file) for p in e["hint_files"]):
            return None
        return next((m.group("version") for p in e["hint_patterns"] if (m := re.search(p, string))), None)

    assert reads(entry("n.json", "net_snmp"), "libnetsnmp.so.45.0.0", "5.9.5.2") == "5.9.5.2"
    assert reads(entry("x.json", "xinetd"), "xinetd", "2.3.15.4") == "2.3.15.4"
    live = entry("l.json", "live555")
    assert any(re.fullmatch(p, "libliveMedia.so.110") for p in live["hint_files"])


def test_licence_file_names():
    assert _licence_entry("/usr/share/license/firmware/pam_tacplus-1.6.1.txt")[:2] == ("pam_tacplus", "1.6.1")
    assert _licence_entry("/usr/share/licenses/oss/license.jsoncpp_1.9.3.txt")[:2] == ("jsoncpp", "1.9.3")
    assert _licence_entry("/usr/share/license/x/rsyslog-8.2312.0-Apache.txt")[:2] == ("rsyslog", "8.2312.0")
    assert _licence_entry("/usr/share/licenses/zlib-1.3.1/COPYING") == ("zlib", "1.3.1", "/usr/share/licenses")
    assert _licence_entry("/usr/share/license/firmware/dhcp-4.1-ESV-R16-P2.txt")[1] == "4.1-ESV-R16-P2"
    assert _licence_entry("/usr/share/licenses/common/Apache-2.0.txt") is None
    assert _licence_entry("/usr/share/license/firmware/lgpl_executables.txt") is None


def _rootfs(tmp_path: Path, extra: dict[str, bytes]) -> dict:
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/etc/hostname": b"dev\n", **extra})
    res = scan(img, tmp_path / "w", isolate=False)
    return {c.name: c for c in res.components}


def test_licence_directory_gives_versionless_components_their_release(tmp_path: Path):
    lic = "/usr/share/license/firmware/"
    by = _rootfs(tmp_path, {
        "/usr/sbin/acmed": _elf(b"listening"), "/usr/sbin/otherd": _elf(b"ready"),
        lic + "acmed-1.5.3.txt": b"BSD\n", lic + "otherd-2.0.txt": b"MIT\n", lic + "thirdd-3.1.txt": b"MIT\n",
        lic + "otherd-2.1.txt": b"MIT\n"})
    assert by["acmed"].version == "1.5.3"
    assert any(e.method == "license:file-name" for e in by["acmed"].evidence)
    assert by["otherd"].version is None  # two releases listed
    assert "thirdd" not in by  # a licence file adds no component


def test_one_licence_file_is_no_manifest(tmp_path: Path):
    by = _rootfs(tmp_path, {"/usr/sbin/acmed": _elf(b"listening"),
                            "/usr/share/license/firmware/acmed-1.5.3.txt": b"BSD\n"})
    assert by["acmed"].version is None


def test_source_directory_recorded_in_the_binary(tmp_path: Path):
    by = _rootfs(tmp_path, {
        "/usr/sbin/acmequality": _elf(b"/home/b/rpm/BUILD/acmequality-1.4.5/src/.libs"),
        # an include directory's series and another project's tree state nothing about these
        "/usr/sbin/otherd": _elf(b"/home/b/build/include/otherd-2.4.1/x.h", b"/home/b/build/acmequality-9.9.9/src/")})
    assert by["acmequality"].version == "1.4.5"
    assert by["otherd"].version is None


def test_configure_argument_names_the_source_directory():
    from firmbom.compose.passes.stated import _source_dir_rx
    m = _source_dir_rx("pcre").search("--with-pcre=/home/x/thirdParty/pcre-8.20/ --with-cc=gcc")
    assert m and (m.group(1) or m.group(2)) == "8.20"
    assert _source_dir_rx("pcre").search("/usr/lib/pcre-8.20/x") is None


def _comp(name: str, version: str | None, files: set[str], database: bool = False) -> _Comp:
    ev = [Evidence("package-db:opkg", "d", "status", name, 0.9)] if database else []
    return _Comp(key=(name, version or ""), name=name, version=version, type="application", origin="unknown",
                 supplier=None, licenses=[], purl_type="opkg", namespace=None, cpe=None, files=files, evidence=ev,
                 properties={}, owner=database, group_key=name, description=None)


class _Stated(StatedReleases):
    def __init__(self, comps: list[_Comp]):
        self.comps = {c.key: c for c in comps}
        self.file_owner = {f: c.key for c in comps if c.owner for f in c.files}


def test_vendor_build_gives_the_project_inside_its_release():
    packages = [_comp("acme-wireless-tools", "29-5", {"iwconfig"}, True),
                _comp("acme-wide-dhcpv6-client", "20080615-11", {"dhcp6c"}, True),
                _comp("acme-gpio", "1", {"gpio"}, True),
                _comp("php7-mod-curl", "7.2.11", {"curl.so"}, True), _comp("php7-cli", "7.2.11", {"php"}, True),
                _comp("php7-fpm", "7.2.11", {"fpm"}, True)]
    inside = [_comp("wireless-tools", None, {"iwconfig"}), _comp("wide-dhcpv6", None, {"dhcp6c"}),
              _comp("curl", None, {"curl.so"}), _comp("gpio", None, {"gpio"})]
    _Stated(packages + inside)._vendor_package_releases()
    assert [c.version for c in inside] == ["29", "20080615", None, None]
