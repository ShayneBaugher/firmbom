"""A program's release read from its own --version format, or from a banner beside bare numbers."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar

ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00" + bytes(44)


def _versions(tmp_path: Path, files: dict[str, bytes]) -> dict[str, str | None]:
    img = tmp_path / "img.tar"
    _tar(img, files)
    r = scan(img, tmp_path / "w", isolate=False)
    return {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}


def test_release_beside_the_programs_own_version_format(tmp_path: Path):
    got = _versions(tmp_path, {
        "/usr/bin/hostname": ELF + b"\x00nisdomainname\x003.23\x00hostname %s\n\x00" + bytes(400),
        "/usr/sbin/update-passwd": ELF + b"\x00other\x003.6.3build1\x00update-passwd %s\n\x00" + bytes(400)})
    assert got == {"hostname": "3.23", "update-passwd": "3.6.3build1"}, got


def test_a_stated_release_decides_among_bare_numbers(tmp_path: Path):
    """gdb-multiarch holds bare "10.0" and "8.4" (other targets) and its package banner "(Ubuntu 15.1-...) ":
    the banner says which number is the release. Bare numbers alone still decide nothing."""
    banner = ELF + b"\x0010.0\x008.4\x00(Ubuntu 15.1-1ubuntu1~24.04.1) \x00Copyright\x00" + bytes(400)
    bare = ELF + b"\x0010.0\x008.4\x00Copyright\x00" + bytes(400)
    got = _versions(tmp_path, {"/usr/bin/gdb-multiarch": banner, "/opt/x/bin/gdb": bare})
    assert got.get("gdb-multiarch") == "15.1" and got.get("gdb") is None, got


def test_release_shapes_and_arch_statements(tmp_path: Path):
    """dpkg states "1.22.6 (amd64)"; libapt-pkg holds a bare "2.8.4" beside a "1.18.5" that is no apt release
    (apt's minors are single digits); the apt programs and dpkg tools join their project."""
    got = _versions(tmp_path, {
        "/usr/bin/dpkg": ELF + b"\x00Remove an essential package\x001.22.6 (amd64)\x00" + bytes(400),
        "/usr/bin/dpkg-query": ELF + b"\x00dpkg-query helper\x00" + bytes(400),
        "/usr/lib/x86_64-linux-gnu/libapt-pkg.so.6.0.0": ELF + b"\x00APT::Cache\x002.8.4\x001.18.5\x00" + bytes(400),
        "/usr/bin/apt-get": ELF + b"\x00apt-get helper\x00" + bytes(400)})
    assert got == {"dpkg": "1.22.6", "dpkg-query": "1.22.6", "libapt-pkg.so.6.0.0": "2.8.4", "apt-get": "2.8.4"}, got


def test_project_named_by_its_own_source_path(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libGLdispatch.so.0.0.0": ELF + b"\x00../src/util/glvnd_pthread.c\x00" + bytes(400),
               "/usr/lib/libother.so.1": ELF + b"\x00../src/util/glvnd_pthread.c\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    names = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert names["libGLdispatch.so.0.0.0"] == "libglvnd" and names.get("libother.so.1") != "libglvnd", names


def test_a_bare_name_format_is_the_programs_own_only_in_its_own_file(tmp_path: Path):
    """"hostname %s" is also a router's configuration line (an acme routing shell prints it): only a file named
    hostname is the hostname program."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/hostname": ELF + b"\x00nisdomainname\x003.23\x00hostname %s\n\x00" + bytes(400),
               "/usr/bin/acmesh": ELF + b"\x00interface %s\x00hostname %s\x002.5.1\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    names = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert names["hostname"] == ("hostname", "3.23"), names
    assert names.get("acmesh", ("",))[0] != "hostname", names


def test_names_other_programs_mention_identify_nothing():
    from firmbom.analyze.rules import index as S
    sigs = lambda s: {h.sig for h in S.scan_strings([(0, s)])}
    assert "less" not in sigs("refresh interval %us must be less than the lifetime %us less 300")
    assert "less" in sigs("less 643 (PCRE2 regular expressions)")
    assert "uhttpd" not in sigs("- uhttpd is NOT running") and "uhttpd" not in sigs("uhttpd")
    assert "threadx" not in sigs("Error reading stack frame from ThreadX thread\n_tx_thread_current_ptr")
    got = {(h.sig, h.version) for h in S.get_database().scan_hinted([(0, "uhttpd")], "uhttpd")}
    assert ("uhttpd", None) in got


def test_the_fuller_statement_of_the_same_release_wins(tmp_path: Path):
    """A tool states "OpenSSH_9.8", the server "OpenSSH_9.8p1": one openssh, release 9.8p1."""
    got = _versions(tmp_path, {
        "/usr/bin/ssh-keyscan": ELF + b"\x00OpenSSH_9.8\x00" + bytes(400),
        "/usr/sbin/sshd": ELF + b"\x00OpenSSH_9.8p1\x00" + bytes(400),
        "/usr/bin/scp-openssh": ELF + b"\x00scp helper\x00" + bytes(400)})
    assert got == {"ssh-keyscan": "9.8p1", "sshd": "9.8p1", "scp-openssh": "9.8p1"}, got


def test_libftdi1_exports_do_not_take_the_old_generation():
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    old = ["ftdi_new", "ftdi_free", "ftdi_init", "ftdi_deinit", "ftdi_usb_open", "ftdi_usb_close",
           "ftdi_set_baudrate", "ftdi_write_data", "ftdi_read_data", "ftdi_get_error_string", "ftdi_enable_bitbang"]
    assert "libftdi" not in {h.sig for h in db.match_exports(old)}
    new = old[:-1] + ["ftdi_get_library_version", "ftdi_set_eeprom_value", "ftdi_readstream"]
    assert "libftdi" in {h.sig for h in db.match_exports(new)}


def test_release_formats_of_multi_program_projects(tmp_path: Path):
    """exfatprogs, pax-utils and hcxtools print their release through a format of their own; each program is
    the project's, at that release."""
    got = _versions(tmp_path, {
        "/usr/sbin/fsck.exfat": ELF + b"\x00Delete\x001.2.0\x00exfatprogs version : %s\n\x00" + bytes(400),
        "/usr/sbin/mkfs.exfat": ELF + b"\x00Format\x001.2.0\x00exfatprogs version : %s\n\x00" + bytes(400),
        "/usr/bin/scanelf": ELF + b"\x00scan\x001.3.7\x00pax-utils-%s: %s\x00" + bytes(400),
        "/usr/bin/hcxacmetool": ELF + b"\x002021\x006.2.4\x00%s %s (C) %s ZeroBeat\n\x00" + bytes(400)})
    assert got == {"fsck.exfat": "1.2.0", "mkfs.exfat": "1.2.0", "scanelf": "1.3.7", "hcxacmetool": "6.2.4"}, got


def test_lua_c_modules_are_separate_projects(tmp_path: Path):
    """lib/lua holds modules of unrelated projects: none is grouped with another by the directory; a module in a
    subdirectory (lua/acmezmq/timer.so) belongs to that module package."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/lua/acmepeg.so": ELF + b"\x00luaopen_acmepeg\x00" + bytes(400),
               "/usr/lib/lua/acmeuv.so": ELF + b"\x00luaopen_acmeuv\x00" + bytes(400),
               "/usr/lib/lua/acmeyaml.so": ELF + b"\x00luaopen_acmeyaml\x00" + bytes(400),
               "/usr/lib/lua/acmezmq.so": ELF + b"\x00luaopen_acmezmq\x00" + bytes(400),
               "/usr/lib/lua/acmezmq/timer.so": ELF + b"\x00luaopen_acmezmq_timer\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    names = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert names["acmepeg.so"] == "acmepeg" and names["acmeuv.so"] == "acmeuv", names
    assert names["timer.so"] == names["acmezmq.so"] == "acmezmq", names


def test_release_in_the_real_name_of_a_copy_under_another_name(tmp_path: Path):
    """The same library bytes as libopen62541.so (scanned) and libopen62541.so.1.3.6: the real name's release."""
    lib = ELF + b"\x00open62541\x00UA_Server_new\x00" + bytes(400)
    got = _versions(tmp_path, {"/usr/lib/libopen62541.so": lib, "/usr/lib/libopen62541.so.1.3.6": lib})
    assert got == {"libopen62541.so": "1.3.6", "libopen62541.so.1.3.6": "1.3.6"}, got


def test_feed24_releases():
    from firmbom.analyze.rules import index as S
    got = lambda s, name: {(h.sig, h.version) for h in S.get_database().scan_hinted([(0, s)], name)}
    assert ("https_dns_proxy", "2023.12.26") in got("2023.12.26-1", "https-dns-proxy")
    assert ("ntripclient", "1.51") in got("$Revision: 1.51 $", "ntripclient")
    assert ("acsccid", "1.1.8") in got("1.1.8", "libacsccid.so")


def test_perl_xs_module_named_by_module_with_its_xs_version(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/perl5/vendor_perl/auto/Acme/Widget/Widget.so":
               ELF + b"\x00Acme::Widget::frob\x001.23\x00v5.36.0\x00" + bytes(400),
               "/usr/lib/perl5/vendor_perl/auto/Acme/Gadget/Gadget.so":
               ELF + b"\x00Acme::Gadget::spin\x00v5.36.0\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["Widget.so"] == ("Acme::Widget", "1.23"), got
    assert got["Gadget.so"] == ("Acme::Gadget", None), got


def test_perl_xs_sub_module_is_its_parent_distributions(tmp_path: Path):
    # Fedora's perl-Encode: auto/Encode/CN/CN.so (XS_VERSION 2.03) beside auto/Encode/Encode.so (3.21), both
    # perl-Encode-3.21's build (their debug links); threads::shared (1.68) beside threads (2.36) is its own
    from test_a_distro_versions import _debuglink, _elf

    def xs(rodata: bytes, link: str) -> bytes:
        return _elf({".rodata": rodata + bytes(64), ".gnu_debuglink": _debuglink(link)})
    lib = "/usr/lib64/perl5/vendor_perl/auto/"
    img = tmp_path / "img.tar"
    _tar(img, {lib + "Acme/CN/CN.so": xs(b"\x00Acme::CN::x\x002.03\x00v5.38.0\x00", "CN.so-3.21-5.fc40.x86_64.debug"),
               lib + "Acme/Acme.so": xs(b"\x00Acme::y\x003.21\x00v5.38.0\x00", "Acme.so-3.21-5.fc40.x86_64.debug"),
               lib + "Thr/Thr.so": xs(b"\x00Thr::y\x002.36\x00v5.38.0\x00", "Thr.so-2.36-3.fc40.x86_64.debug"),
               lib + "Thr/Shared/Shared.so": xs(b"\x00Thr::Shared::x\x001.68\x00v5.38.0\x00",
                                                "Shared.so-1.68-3.fc40.x86_64.debug"),
               lib + "Other/Zip/Zip.so": ELF + b"\x00Other::Zip::z\x001.5\x00v5.38.0\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["CN.so"] == ("Acme", "3.21"), got
    assert got["Acme.so"] == ("Acme", "3.21"), got
    assert got["Thr.so"] == ("Thr", "2.36"), got
    assert got["Shared.so"] == ("Thr::Shared", "1.68"), got
    assert got["Zip.so"] == ("Other::Zip", "1.5"), got  # no parent module: its own name


def test_perl_xs_module_of_a_listed_distribution_is_named_by_it(tmp_path: Path):
    # Fedora's perl-Scalar-List-Utils, perl-Filter: List::Util's and the Filter modules' XS_VERSION is their
    # distribution's release (data/perl_xs_dists.json), so the files are the distribution, and not a lead
    from firmbom.tiers import LEAD
    lib = "/usr/lib64/perl5/vendor_perl/auto/"
    img = tmp_path / "img.tar"
    _tar(img, {lib + "List/Util/Util.so": ELF + b"\x00List::Util::x\x001.63\x00v5.38.0\x00" + bytes(400),
               lib + "Filter/Util/Call/Call.so": ELF + b"\x00Filter::Util::Call::x\x001.64\x00v5.38.0\x00" + bytes(400),
               lib + "Filter/tee/tee.so": ELF + b"\x00Filter::tee::x\x001.64\x00v5.38.0\x00" + bytes(400),
               lib + "Term/ReadKey/ReadKey.so": ELF + b"\x00Term::ReadKey::x\x002.38\x00v5.38.0\x00" + bytes(400),
               lib + "Acme/Unlisted/Unlisted.so": ELF + b"\x00Acme::Unlisted::x\x000.5\x00v5.38.0\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c for c in r.components for f in c.files}
    assert (got["Util.so"].name, got["Util.so"].version) == ("Scalar-List-Utils", "1.63")
    assert (got["Call.so"].name, got["Call.so"].version) == ("Filter", "1.64")
    assert got["tee.so"] is got["Call.so"]
    assert (got["ReadKey.so"].name, got["ReadKey.so"].version) == ("TermReadKey", "2.38")
    assert all(got[f].properties.get("firmbom:tier") != LEAD for f in ("Util.so", "Call.so", "ReadKey.so"))
    # a module the table does not list keeps its module name, and stays a lead
    assert (got["Unlisted.so"].name, got["Unlisted.so"].version) == ("Acme::Unlisted", "0.5")
    assert got["Unlisted.so"].properties.get("firmbom:tier") == LEAD


def test_perl_xs_listed_parent_carries_its_sub_modules(tmp_path: Path):
    # Fedora's perl-Encode: Encode.so (3.21) with Encode::CN's CN.so (2.03) of the same RPM build is Encode 3.21
    from firmbom.tiers import LEAD
    from test_a_distro_versions import _debuglink, _elf

    def xs(rodata: bytes, link: str) -> bytes:
        return _elf({".rodata": rodata + bytes(64), ".gnu_debuglink": _debuglink(link)})
    lib = "/usr/lib64/perl5/vendor_perl/auto/"
    img = tmp_path / "img.tar"
    _tar(img, {lib + "Encode/CN/CN.so": xs(b"\x00Encode::CN::x\x002.03\x00v5.38.0\x00", "CN.so-3.21-5.fc40.x86_64.debug"),
               lib + "Encode/Encode.so": xs(b"\x00Encode::y\x003.21\x00v5.38.0\x00",
                                            "Encode.so-3.21-5.fc40.x86_64.debug")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c for c in r.components for f in c.files}
    assert got["CN.so"] is got["Encode.so"]
    assert (got["Encode.so"].name, got["Encode.so"].version) == ("Encode", "3.21")
    assert got["Encode.so"].properties.get("firmbom:tier") != LEAD


def test_perl_xs_modules_of_one_distribution_that_disagree_give_no_version(tmp_path: Path):
    lib = "/usr/lib64/perl5/vendor_perl/auto/"
    img = tmp_path / "img.tar"
    _tar(img, {lib + "Filter/Util/Call/Call.so": ELF + b"\x00Filter::Util::Call::x\x001.64\x00v5.38.0\x00" + bytes(400),
               lib + "Filter/tee/tee.so": ELF + b"\x00Filter::tee::x\x001.60\x00v5.38.0\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c for c in r.components for f in c.files}
    assert got["Call.so"].name == "Filter" and got["Call.so"].version is None


def test_feed25_project_boundaries_and_formats():
    from firmbom.analyze.rules import index as S
    db = S.get_database()

    def member(sid, path):
        parts = path.split("/")
        return any(rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):])) for rx in db.signatures[sid].members)
    assert member("hcxtools", "usr/bin/hcxpcapngtool") and not member("hcxtools", "usr/sbin/hcxdumptool")
    assert member("libimobiledevice", "usr/bin/idevice_id") and not member("libimobiledevice", "usr/bin/idevicerestore")
    assert member("slang", "usr/lib/slang/v2/modules/zlib-module.so")
    assert member("graphicsmagick", "usr/lib/GraphicsMagick-1.3.35/modules-Q8/coders/bmp.so")
    hits = lambda s: {(h.sig, h.version) for h in S.scan_strings([(0, s)])}
    for sid in ("lksctp_tools", "openobex", "hplip", "klish", "pps_tools", "xmlrpc_c"):
        assert sid in db.signatures, sid  # loaded: each has something to match


def test_project_programs_take_their_librarys_release_name(tmp_path: Path):
    """lksctp-tools' programs link libsctp.so.1, whose real name libsctp.so.1.0.19 is the project's release."""
    got = _versions(tmp_path, {
        "/usr/lib/libsctp.so.1.0.19": ELF + b"\x00sctp_bindx\x00" + bytes(400),
        "/usr/bin/psmisc-acme": ELF + b"\x00x\x00" + bytes(400),
        "/usr/libexec/killall": ELF + b"\x00x\x0023.4\x00killall (PSmisc) %s\n\x00" + bytes(400)})
    assert got["libsctp.so.1.0.19"] == "1.0.19", got
    assert got["killall"] == "23.4", got


def test_python_extension_modules_are_named_by_their_package(tmp_path: Path):
    """site-packages/acmexml/etree.cpython-311-...so is acmexml's; a top-level extension module is named by its
    module without the ABI tag; "ElementTree 1.3 and acmexml 2.0" is prose about an API, not the release."""
    sp = "/usr/lib/python3.11/site-packages/"
    img = tmp_path / "img.tar"
    _tar(img, {sp + "acmexml/etree.cpython-311-x86_64-linux-gnu.so":
               ELF + b"\x00  ElementTree 1.3 and acmexml 2.0.  It returns\x00" + bytes(400),
               sp + "acmexml/html/diff.cpython-311-x86_64-linux-gnu.so": ELF + b"\x00x\x00" + bytes(400),
               sp + "acmeifaces.cpython-311-x86_64-linux-gnu.so": ELF + b"\x00y\x00" + bytes(400),
               sp + "_acme_backend.abi3.so": ELF + b"\x00z\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["etree.cpython-311-x86_64-linux-gnu.so"] == ("acmexml", None), got
    assert got["diff.cpython-311-x86_64-linux-gnu.so"][0] == "acmexml", got
    assert got["acmeifaces.cpython-311-x86_64-linux-gnu.so"][0] == "acmeifaces", got
    assert got["_acme_backend.abi3.so"][0] == "acme_backend", got


def test_erlang_otp_applications_are_versioned_by_their_directory(tmp_path: Path):
    """lib/erlang/lib/asn1-5.0.17/priv/lib/asn1rt_nif.so is OTP's asn1 application, release 5.0.17."""
    got = {}
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/erlang/lib/asn1-5.0.17/priv/lib/asn1rt_nif.so": ELF + b"\x00x\x00" + bytes(400),
               "/usr/lib/erlang/lib/os_mon-2.7.1/priv/bin/memsup": ELF + b"\x00y\x00" + bytes(400),
               "/usr/lib/erlang/lib/os_mon-2.7.1/priv/bin/cpu_sup": ELF + b"\x00z\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["asn1rt_nif.so"] == ("erlang-asn1", "5.0.17"), got
    assert got["memsup"] == got["cpu_sup"] == ("erlang-os_mon", "2.7.1"), got


def test_feed26_banners():
    from firmbom.analyze.rules import index as S
    hits = lambda s: {(h.sig, h.version) for h in S.scan_strings([(0, s)])}
    assert ("dhcp_forwarder", "0.11") in hits("dhcp-forwarder 0.11")
    assert ("nbd", "3.19") in hits("nbd 3.19") and ("nbd", "3.19") in hits("This is nbd-server version 3.19")
    assert not {h for h in hits("no longer supported since nbd 3.10.") if h[0] == "nbd" and h[1]}
    assert ("mac_telnet", "0.4.0") in hits("MAC-Ping 0.4.0")
    assert ("gperftools", "2.15") in hits("gperftools 2.15")
    assert ("openzwave", "1.6.1149") in hits("openzwave-1.6.1149/cpp/src/Driver.cpp")
    assert ("acpica", None) in hits("Intel ACPI Component Architecture")
    assert ("serdisplib", None) in hits("  acme_tool version %d.%d   (using serdisplib version %d.%d)")


def test_feed27_lua_modules_and_tools():
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    hits = lambda s: {(h.sig, h.version) for h in S.scan_strings([(0, s)])}
    assert ("lua_eco", "2.5.1") in hits("Lua-eco 2.5.1")
    assert ("luasec", "1.3.1") in hits("LuaSec 1.3.1 - Copyright (C) 2006-2023 Acme Person")
    assert ("ola", None) in hits("Configure ArtNet devices managed by OLA.")
    assert not {h for h in hits("SOLARIS VIOLATION") if h[0] == "ola"}

    def member(sid, path):
        parts = path.split("/")
        return any(rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):])) for rx in db.signatures[sid].members)
    assert member("lua_eco", "usr/lib/lua/eco/log.so") and member("lua_eco", "usr/lib/lua/eco/core/file.so")
    assert member("luasec", "usr/lib/lua/ssl.so") and not member("luasec", "usr/lib/lua/eco/core/ssl.so")


def test_ruby_gem_extensions_are_named_by_their_gem(tmp_path: Path):
    """A gem's native extension lives in a directory named by the gem's release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/ruby/gems/3.2/extensions/x86_64-linux-gnu/3.2/acmerbs-2.8.2/acmerbs_extension.so":
               ELF + b"\x00x\x00" + bytes(400),
               "/usr/lib/ruby/gems/3.2/gems/acmegem-1.4.0/lib/acmegem/acmegem.so": ELF + b"\x00y\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["acmerbs_extension.so"] == ("acmerbs", "2.8.2"), got
    assert got["acmegem.so"] == ("acmegem", "1.4.0"), got


def test_lone_release_a_program_passes_to_zlib_is_not_its_own():
    """A program calling inflateInit_ holds zlib's ZLIB_VERSION ("1.2.13") beside its own lone release."""
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    strs = [(0, "1.2.13"), (10, "1.7.3"), (20, "acmed version %s")]
    assert not [h for h in db.scan_hinted(strs, "ttyd") if h.sig == "ttyd"]  # two lone releases: neither
    got = {(h.sig, h.version) for h in db.scan_hinted(strs, "ttyd", {"1.2.13"})}
    assert ("ttyd", "1.7.3") in got and ("ttyd", "1.2.13") not in got, got
    zlib = db.signatures["zlib"]
    assert "inflateInit_" in zlib.header_imports and zlib.header_release.fullmatch("1.2.13")


def test_feed28_members_and_real_names(tmp_path: Path):
    """libxslt's real name is its release; ipset's program joins its library's release."""
    got = _versions(tmp_path, {
        "/usr/lib/x86_64-linux-gnu/libxslt.so.1.1.35": ELF + b"\x00xsltApplyStylesheet\x00" + bytes(400),
        "/usr/lib/x86_64-linux-gnu/libipset.so.13.4.0": ELF + b"\x00ipset_session_init\x007.22\x00" + bytes(400),
        "/usr/sbin/ipset": ELF + b"\x00x\x00" + bytes(400)})
    assert got["libxslt.so.1.1.35"] == "1.1.35", got
    assert got["libipset.so.13.4.0"] == got["ipset"] == "7.22", got


def test_more_libraries_named_by_release(tmp_path: Path):
    got = _versions(tmp_path, {
        "/usr/lib/libhiredis.so.1.4.0": ELF + b"\x00redisConnect\x00" + bytes(400),
        "/usr/lib/x86_64-linux-gnu/libtalloc.so.2.4.3": ELF + b"\x00talloc_named\x00" + bytes(400),
        "/usr/lib/libtins.so.4.4": ELF + b"\x00x\x00" + bytes(400)})
    # (hiredis names its library by the series only, <major>.<minor>.0: hiredis 1.4.1 installs libhiredis.so.1.4.0)
    assert got == {"libhiredis.so.1.4.0": None, "libtalloc.so.2.4.3": "2.4.3", "libtins.so.4.4": "4.4"}, got


def test_feed29_variants_and_driver_modules(tmp_path: Path):
    """flashrom's configuration variants state its release; apr-util's driver modules are its members (they join
    apr-util where its library is identified by its exports, which this fixture's ELF has none of)."""
    got = _versions(tmp_path, {"/usr/sbin/flashrom-spi": ELF + b"\x00x\x00v1.2.1\x00" + bytes(400)})
    assert got["flashrom-spi"] == "1.2.1", got
    from firmbom.analyze.rules import index as S
    rxs = S.get_database().signatures["apr_util"].members
    assert any(rx.fullmatch("apr_ldap-1.so") for rx in rxs) and any(rx.fullmatch("apr_dbd_sqlite3-1.so") for rx in rxs)


def test_feed30_lora_hals_share_program_names():
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    got = {(h.sig, h.version) for h in db.scan_hinted([(0, "Version: 2.1.0;")], "test_loragw_com")}
    assert ("sx1302_hal", "2.1.0") in got, got
    assert not db.scan_hinted([(0, "Version: 2.1.0;")], "acme_tool")
    lg = db.signatures["lora_gateway"].members
    assert any(rx.fullmatch("test_loragw_cal") for rx in lg)
    assert not any(rx.fullmatch("test_loragw_cal") for rx in db.signatures["sx1302_hal"].members)


def test_feed31_programs_named_apart_from_their_project():
    from firmbom.analyze.rules import index as S
    hits = lambda s: {h.sig for h in S.scan_strings([(0, s)])}
    assert "open2300" in hits("Version %s (C)2003-2006 Kenneth Lavrsen.")
    assert "bottlerocket" in hits("BottleRocket version %s")
    assert "bfdd" in hits("%s: bfdd closed connection")
    assert "netstinky" in hits("Could not reverse domain name when checking blacklist: %s")


def test_feed32_moreutils_usage_text():
    from firmbom.analyze.rules import index as S
    hits = lambda s: {h.sig for h in S.scan_strings([(0, s)])}
    assert "moreutils" in hits("Usage: ifne [-n] command [args]")
    assert "moreutils" in hits("Reports interface existence via return code")
    assert "moreutils" not in hits("Usage: acme [-n] command")


def test_feed33_member_boundaries():
    from firmbom.analyze.rules import index as S
    db = S.get_database()

    def member(sid, path):
        parts = path.split("/")
        return any(rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):])) for rx in db.signatures[sid].members)
    assert member("hplip", "usr/lib/sane/libsane-hpaio.so.1.0.0")
    assert not member("sane_backends", "usr/lib/sane/libsane-hpaio.so.1.0.0")
    assert member("sane_backends", "usr/lib/sane/libsane-epson2.so.1.0.32")
    assert member("newt", "usr/lib/python3.11/site-packages/_snack.so")
    assert member("unixodbc", "usr/lib/libodbcpsqlS.so.1") and member("unixodbc", "usr/lib/libnn.so.1.0.0")


def test_musl_toolchain_path_is_not_musl_inside():
    """OpenWrt binaries carry their toolchain's build path (build_dir/toolchain-<arch>_musl/musl-1.2.4) in compile
    flags: that says how the file was built, not that musl is inside it."""
    from firmbom.analyze.rules import index as S
    f = lambda s: {(h.sig, h.version) for h in S.scan_strings([(0, s)]) if h.sig == "musl"}
    assert not f("/b/build_dir/toolchain-x86_64_gcc-12.3.0_musl/musl-1.2.4")
    assert not f("/b/build_dir/toolchain-x86_64_gcc-12.3.0_musl/musl-1.2.4/include")
    assert f("musl libc 1.2.3") == {("musl", "1.2.3")}


def test_sightings_that_name_other_software():
    """A ClamAV file-type row, an FTP client's server-name table, a rules generator's option name and a pre-1.0 gzip
    number inside binary data are not those projects."""
    from firmbom.analyze.rules import index as S
    f = lambda s: {h.sig for h in S.scan_strings([(0, s)])}
    assert "python" not in f("0:0:f80c0d0a:Python 3.5.1- byte-compiled (.pyc):CL_TYPE_ANY:CL_TYPE_PYTHON_COMPILED:200")
    assert "proftpd" not in f("ProFTPD 1.2.5")
    assert "proftpd" in f("220 ProFTPD 1.3.5e Server (Acme) [192.0.2.1]") and "proftpd" in f("ProFTPD Version 1.3.6")
    assert "udev" not in f("NOTE: You should generate a udev rules file with udev-version 201")
    assert "gzip" not in f("x gzip 0.033 y") and "gzip" in f("gzip 1.12")


def test_feed34_lone_releases_and_release_lines(tmp_path: Path):
    """GnuPG 1.4's gpg1 is its own release line, not GnuPG 2's member; lone releases in projects' own files."""
    got = _versions(tmp_path, {
        "/usr/bin/gpg2": ELF + b"\x00gpg (GnuPG) 2.2.39\x00" + bytes(400),
        "/usr/bin/gpg1": ELF + b"\x00x\x001.4.23\x00" + bytes(400),
        "/usr/lib/libudns.so.0.0.0": ELF + b"\x00dns_init\x000.4\x00" + bytes(400),
        "/usr/lib/lua/lpeg.so": ELF + b"\x00luaopen_lpeg\x001.0.2\x00" + bytes(400)})
    assert got["gpg1"] == "1.4.23" and got["gpg2"] == "2.2.39", got
    assert got["libudns.so.0.0.0"] == "0.4" and got["lpeg.so"] == "1.0.2", got
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    assert not db.scan_hinted([(0, "22.03.5"), (9, "20.21.0")], "libovn-22.03.so.0.0.5") == []
    assert db.signatures["lyaml"].own_banner and db.signatures["gensio"].own_banner


def test_feed35_carved_byte_and_own_lone_releases(tmp_path: Path):
    """A carved string that glues one punctuation byte to MPFR's or MPC's release; Speex, DBI and psqlODBC."""
    got = _versions(tmp_path, {
        "/usr/lib/libmpfr.so.6.2.1": ELF + b"\x00mpfr_init2\x00\xf0>4.2.1\x00" + bytes(400),
        "/usr/lib/libmpc.so.3.3.1": ELF + b"\x00mpc_init2\x00\x08@1.3.1\x00" + bytes(400),
        "/usr/lib/libspeex.so.1.5.2": ELF + b"\x00speex_encode\x001.2.1\x00" + bytes(400),
        "/usr/lib/perl5/5.28/auto/DBI/DBI.so": ELF + b"\x00-ithread\x001.643\x00" + bytes(400),
        "/usr/lib/psqlodbcw.so": ELF + b"\x00procedure\x0009.00.1399\x0011.00.0000\x00" + bytes(400)})
    assert got["libmpfr.so.6.2.1"] == "4.2.1" and got["libmpc.so.3.3.1"] == "1.3.1", got
    assert got["libspeex.so.1.5.2"] == "1.2.1" and got["DBI.so"] == "1.643", got
    assert got["psqlodbcw.so"] == "11.00.0000", got


def test_libclang_names_its_release_alone():
    from firmbom.analyze.rules import index as S
    f = lambda s: {(h.sig, h.version) for h in S.scan_strings([(0, s)])}
    assert ("llvm_clang", "18.1.3") in f("Clang 18.1.3")


def test_lone_string_does_not_compete_with_the_release_format(tmp_path: Path):
    """iw prints "iw version %s" with 6.9; a stray lone "3.2" elsewhere in the file is not its release."""
    got = _versions(tmp_path, {
        "/usr/sbin/iw": ELF + b"\x00nl80211 3.2\x00" + bytes(64) + b"\x003.2\x00" + bytes(300)
        + b"\x00iw version %s\x00\x006.9\x00" + bytes(400)})
    assert got["iw"] == "6.9", got


def test_sudo_lone_release_is_a_modern_one():
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    assert [h.version for h in db.scan_hinted([(0, "1.4.1")], "sudoers.so") if h.sig == "sudo"] == []
    assert [h.version for h in db.scan_hinted([(0, "1.9.16p2")], "sudoers.so") if h.sig == "sudo"] == ["1.9.16p2"]


def test_feed37_format_release_hfsprogs_and_libexslt(tmp_path: Path):
    """BottleRocket prints its release through a format; hfsprogs carries Apple's number; libexslt links
    libxslt and joins it."""
    from test_unresolved_needed import elf_needing
    got = _versions(tmp_path, {
        "/usr/bin/br": ELF + b"\x00BottleRocket version %s\n\x00x\x000.04c\x00" + bytes(400),
        "/usr/sbin/fsck.hfsplus": ELF + b"\x00fsck_hfs run at %s\x00540.1.linux3\x00" + bytes(400),
        "/usr/lib/libxslt.so.1.1.35": ELF + b"\x00libxslt-1.1.37\x00" + bytes(400),
        "/usr/lib/libexslt.so.0.8.20": elf_needing("libxslt.so.1", soname="libexslt.so.0")
        + b"\x00libxslt-1.1.37/libexslt/common.c\x00" + bytes(400)})
    assert got["br"] == "0.04c" and got["fsck.hfsplus"] == "540.1.linux3", got
    assert got["libexslt.so.0.8.20"] == "1.1.37", got


def test_feed38_python_extension_releases(tmp_path: Path):
    """Extension modules that state their package's release alone; a linked library's release is not it."""
    sp = "/usr/lib/python3.11/site-packages/"
    got = _versions(tmp_path, {
        sp + "lxml/etree.cpython-311-x86_64-linux-musl.so": ELF + b"\x00xmlParseDoc\x002.10.3\x004.9.3\x00" + bytes(400),
        sp + "PIL/_imaging.cpython-311-x86_64-linux-musl.so": ELF + b"\x00jpeg\x001.2.13\x009.5.0\x00" + bytes(400),
        sp + "netifaces.cpython-311-x86_64-linux-musl.so": ELF + b"\x00ifaddrs\x000.11.0\x00" + bytes(400),
        sp + "psycopg2/_psycopg.cpython-311-x86_64-linux-musl.so": ELF + b"\x00x\x002.9.7 (dt dec pq3 ext lo64)\x00"
        + bytes(400)})
    assert got["etree.cpython-311-x86_64-linux-musl.so"] == "4.9.3", got
    assert got["_imaging.cpython-311-x86_64-linux-musl.so"] == "9.5.0", got
    assert got["netifaces.cpython-311-x86_64-linux-musl.so"] == "0.11.0", got
    assert got["_psycopg.cpython-311-x86_64-linux-musl.so"] == "2.9.7", got


def test_zlib_ng_is_not_zlib(tmp_path: Path):
    """zlib-ng keeps zlib's deflate banner; its own " zlib-ng 2.2.4" names it."""
    got = _versions(tmp_path, {
        "/usr/lib/libz-ng.so.2.2.4": ELF + b"\x00deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly\x00 zlib-ng 2.2.4\x00"
        + bytes(400)})
    assert got["libz-ng.so.2.2.4"] == "2.2.4", got



def test_luau_is_not_lua(tmp_path: Path):
    """Luau carries "Lua 5.1.4" beside its own C++ namespace: it is Luau, not Lua 5.1.4."""
    from firmbom.scan import scan
    from test_build_paths import _tar
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/luau": ELF + b"\x00_ZN4Luau5Lexer8readNextEv\x00Lua 5.1.4\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {(c.name, c.version) for c in r.components}
    assert ("lua", "5.1.4") not in got and any(n == "luau" for n, _ in got), got


def test_gst_plugin_module_libraries_join_their_module(tmp_path: Path):
    """libgstvideo-1.0.so is gst-plugins-base's, stated by its plug-ins' release format."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/gstreamer-1.0/libgstadder.so":
               ELF + b"\x00GStreamer Base Plug-ins source release\x001.20.5\x00adder\x00" + bytes(400),
               "/usr/lib/libgstvideo-1.0.so.0.2005.0": ELF + b"\x00gst_video_info_init\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert owner.get("libgstvideo-1.0.so.0.2005.0") == ("gst-plugins-base", "1.20.5"), owner


def test_python_extension_modules_named_by_project(tmp_path: Path):
    """_cffi_backend is cffi's (its lone release beside the interpreter's), pvectorc pyrsistent's."""
    img = tmp_path / "img.tar"
    sp = "/usr/lib/python3.11/site-packages/"
    _tar(img, {sp + "_cffi_backend.cpython-311-x86_64-linux-musl.so":
               ELF + b"\x00LIBFFI_BASE_8.0\x001.16.0\x003.11.7\x00" + bytes(400),
               sp + "pvectorc.cpython-311-x86_64-linux-musl.so":
               ELF + b"\x00PyInit_pvectorc\x00pyrsistent._transformations\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1].split(".")[0]: (c.name, c.version) for c in r.components for f in c.files}
    assert owner.get("_cffi_backend") == ("cffi", "1.16.0"), owner
    assert owner.get("pvectorc", ("",))[0] == "pyrsistent", owner


def test_hint_files_match_mixed_case_names(tmp_path: Path):
    """libliveMedia.so's lone "2023.01.19" (hint_files are matched against the lowercased name); postfix's
    "3.10.15" beside a "2.0.0" default."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libliveMedia.so.107.2.4": ELF + b"\x00RTSPServer\x002023.01.19\x00" + bytes(400),
               "/usr/lib/postfix/libpostfix-global.so": ELF + b"\x00mail_version\x003.10.15\x00x\x002.0.0\x00"
               + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("live555") == "2023.01.19" and got.get("postfix") == "3.10.15", got


def test_compiler_comment_does_not_take_a_cpp_named_library(tmp_path: Path):
    """"GCC: (Acme 14.2.0) 14.2.0" in libacme-crt-cpp.so says what built it; /usr/bin/cpp is gcc's own."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacme-crt-cpp.so": ELF + b"\x00acme_crt_init\x00GCC: (Acme 14.2.0) 14.2.0\x00" + bytes(400),
               "/usr/bin/gcc": ELF + b"\x00GCC: (Acme 14.2.0) 14.2.0\x00gcc version 14.2.0 (Acme 14.2.0)\x00" + bytes(400),
               "/usr/bin/cpp": ELF + b"\x00GCC: (Acme 14.2.0) 14.2.0\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files
             if not c.properties.get("firmbom:embedded")}
    assert owner.get("libacme-crt-cpp.so") != "gcc", owner
    assert owner.get("cpp") == "gcc", owner


def test_guess_skips_prose_about_other_releases_and_series_names():
    from firmbom.compose.compose import Composer
    g = Composer._guess_version
    assert g("acmeview", ["    * FIX : Fixes building Acmeview 0.14 with the -Werror flag"]) is None
    assert g("acmeview", ["based on Acmeview 84.22.1"]) is None
    assert g("acmeview", ["Use an appearance similar to Acmeview 0.12"]) is None
    assert g("acmeview", ["This will be an error in Dart Acmeview 2.0.0."]) is None
    # the program installed under its API series, which also names its library
    assert g("acmeterm", ["libacmeterm-2.91.so.0", "acmeterm-2.91"]) is None
    assert g("acmefio", ["acmefio-3.34"]) == "3.34"  # a lone name-release string is the release
    assert g("acmeview", ["Acmeview 1.2.3 ready"]) == "1.2.3"
    assert g("acmeterm", ["acmeterm-2.91.4"]) == "2.91.4"


def test_release_beside_another_things_version_format():
    """fig2dev's Gerber driver: "Version: %s" "0.1.1" "Driver version: %s" print a driver's number."""
    import re as _re
    from firmbom.compose import compose as C
    data = (b"\x00acmefig --help\x00Usage: acmefig [options]\x00Creator: %s\x00Version: %s\x000.1.1\x00"
            b"Driver version: %s\x00Creation date: %s\x00")
    cs = [(m.start(), m.end(), m.group().decode()) for m in C._C_STRING.finditer(data)]
    assert C.Composer._release_by_own_format("acmefig", cs, data) is None
    own = data.replace(b"Driver version: %s", b"Creation host: %s")
    cs = [(m.start(), m.end(), m.group().decode()) for m in C._C_STRING.finditer(own)]
    assert C.Composer._release_by_own_format("acmefig", cs, own) == "0.1.1"


def test_release_beside_a_built_with_format():
    """a68g lists the libraries it was built with: "6.6" beside "With ncurses %s\n" is ncurses'."""
    from firmbom.compose import compose as C
    data = (b"\x00acmegol --help\x00Acmegol version %s\n\x00Usage: acmegol [options]\x00"
            b"6.6\x00With ncurses %s\n\x00With GNU libc version %s\n\x00")
    cs = [(m.start(), m.end(), m.group().decode()) for m in C._C_STRING.finditer(data)]
    assert C._distant_own_release("acmegol", cs, data) is None
    own = data.replace(b"With ncurses %s\n", b"Input file: %s\n")
    cs = [(m.start(), m.end(), m.group().decode()) for m in C._C_STRING.finditer(own)]
    assert C._distant_own_release("acmegol", cs, own) == "6.6"


def test_arch_and_rpm_debug_source_directories_name_the_release(tmp_path: Path):
    """Arch's makepkg maps $srcdir to /usr/src/debug/<pkgbase>/ (the unpacked tarball directory below names the
    release); Fedora's debuginfo uses /usr/src/debug/<name>-<version>-<release>.<arch>/."""
    from firmbom.compose import compose as C
    arch = C._ARCH_BUILD_DIR
    assert arch.search("/usr/src/debug/acme-c-io/acme-c-io-1.0.0/source/channel.c").groups() == ("acme-c-io", "1.0.0")
    assert arch.search("/usr/src/debug/llvm/llvm-project-23.1.5.src/libcxxabi/src/x.cpp").groups() \
        == ("llvm", "23.1.5.src")
    assert C._build_dir_version("23.1.5.src") == "23.1.5"
    assert arch.search("/usr/src/debug/openssl/3.5.9-r0/ssl/s3_lib.c") is None  # Yocto's
    assert arch.search("/usr/src/debug/acme/build-x86_64/x.c") is None
    assert arch.search("/usr/src/debug/acme-5.2.26-3.fc40.x86_64/lib/acme-8.2/x.c") is None
    rpm = C._RPM_DEBUG_DIR
    assert rpm.search("/usr/src/debug/acme-5.2.26-3.fc40.x86_64/lib/x.c").groups() == ("acme", "5.2.26")
    got = _versions(tmp_path, {"/usr/bin/acmekit": ELF + b"\x00acmekit_init\x00"
                               b"/usr/src/debug/acmekit/acmekit-0.7.0/src/core/Platform.cpp\x00" + bytes(400)})
    assert got == {"acmekit": "0.7.0"}, got


def test_arch_build_tree_and_rust_author_metadata_name_the_release(tmp_path: Path):
    """Arch's makepkg builds in /build/<pkgbase>/src/<name>-<version>/ (Go keeps it, and so does a program not
    built with the prefix map); a Rust program stores clap's author and version back to back."""
    from firmbom.compose import compose as C
    arch = C._ARCH_BUILD_DIR
    assert arch.search("/build/acme-tools/src/acme-7.3.7/tools/acme/x.c").groups() == ("acme-tools", "7.3.7")
    assert arch.search("/build/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/acme-1.12.0/src/x.rs") is None
    assert arch.search("/build/reproducible-path/acme-1.2.3/src/x.c") is None
    rx = C._RUST_AUTHOR_RELEASE
    assert [m.group(1) for m in rx.finditer(b"zz Ann Acme <ann@acme.example>0.4.4get-provisions")] == [b"0.4.4"]
    assert not list(rx.finditer(b"<ann@acme.example>\x000.4.4\x00"))
    rust = ELF + b"\x00/.cargo/registry/src/x.rs\x00rust_panic\x00" + b"usage text Ann Acme <ann@acme.example>2.1.5NOTE: in" \
        + bytes(400)
    got = _versions(tmp_path, {"/usr/bin/acmesort": rust})
    assert got == {"acmesort": "2.1.5"}, got


def test_ghc_library_named_by_its_hackage_package(tmp_path: Path):
    """libHS<package>-<version>-<unit hash>[-<component>]-ghc<version>.so is that Hackage package."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libHSacme-json-2.2.5.0-LALWdffZwruKqSgs7dBHMT-ghc9.6.7.so":
               ELF + b"\x00acmejson_init\x00" + bytes(400),
               "/usr/lib/libHSacme-ci-0.18.1-4e0YquzFIosByKTzKuVLSy-acme-ci-internal-ghc9.6.7.so":
               ELF + b"\x00acmeci_init\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1].split("-", 2)[1]: (c.name, c.version, c.purl) for c in r.components for f in c.files}
    assert got["json"] == ("acme-json", "2.2.5.0", "pkg:hackage/acme-json@2.2.5.0"), got
    assert got["ci"] == ("acme-ci", "0.18.1", "pkg:hackage/acme-ci@0.18.1"), got


def test_guess_reads_coloured_parenthesised_and_gnu_style_banners():
    from firmbom.compose.compose import Composer
    g = Composer._guess_version
    assert g("acmetest", ["\n\t\x1b[1;36macmetest version 1.10.0\n - https://acme.example -\n"]) == "1.10.0"
    assert g("nm-acme-service", ["nm-acme[%ld] %-7s nm-acme-service (version 1.3.2) starting...\n"]) == "1.3.2"
    assert g("jsvc", ["jsvc (Acme Commons Daemon) 1.6.1"]) == "1.6.1"
    assert g("acme_command", ["acme_command (ACME) 4.2.0\nLicense LGPLv3+"]) == "4.2.0"
    assert g("acmed", ["acmed (C) 2.0 Acme"]) is None  # a copyright mark is no project
    assert g("acmed", ["acmed (built 2026) 1.2.3"]) is None


def test_community_copyright_holder_is_no_vendor(tmp_path: Path):
    """A copyright credited to a project's developers or contributors does not make a binary proprietary."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeplay": ELF + b"\x00acmeplay_main\x00Copyright (C) 1996-2024 the Acme Player developers\x00"
               + bytes(400),
               "/usr/bin/acmevend": ELF + b"\x00acmevend_main\x00Copyright (C) 2024 Acme Widgets Corporation\x00"
               + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.origin for c in r.components for f in c.files}
    assert got["acmeplay"] != "proprietary", got
    assert got["acmevend"] == "proprietary", got


def test_generic_release_named_stem_needs_its_exact_name():
    from firmbom.compose.compose import _release_named
    assert _release_named("libpanel", "6.4") and _release_named("libpanelw", "6.4")
    assert not _release_named("libpanel-1", "1.0.0")  # GNOME's libpanel, not ncurses'
    assert _release_named("libpcap", "1.10.5") and not _release_named("libhiredis", "1.4.0")
def test_series_in_the_name_repeated_after_the_soversion(tmp_path: Path):
    """libAcmeKit-3_3.so.32.3.3.11 names release 3.3.11; libAcmeMath-3_1.so.29.11.0 names none."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libAcmeKit-3_3.so.32.3.3.11": ELF + b"\x00acmekit_init\x00" + bytes(400),
               "/usr/lib/libAcmeMath-3_1.so.29.11.0": ELF + b"\x00acmemath_init\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got["libAcmeKit-3_3.so.32.3.3.11"] == "3.3.11", got
    assert got["libAcmeMath-3_1.so.29.11.0"] is None, got
def test_meson_source_directory_names_the_groups_own_release(tmp_path: Path):
    """meson's "../<tarball dir>/src/x.c" names the release when the group's name is one of its words."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeloop": ELF + b"\x00acmeloop_main\x00../acmeAV-Acmeloop-release-1.2.1/src/engine.cxx\x00"
               + bytes(400),
               "/usr/lib/acmed/modules/ngx_acme_shield_module.so":
               ELF + b"\x00shield_init\x00../shieldx-1.7/shield_src/runtime.c\x00" + bytes(400),
               "/usr/bin/acmesub": ELF + b"\x00acmesub_main\x00../subprojects/acmesub-2.0/x.c\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["acmeloop"] == ("acmeloop", "1.2.1"), got
    assert got["ngx_acme_shield_module.so"][1] is None, got
    assert got["acmesub"][1] is None, got


def test_python_import_name_of_another_project_names_the_distribution(tmp_path: Path):
    """site-packages/cairo/_cairo.*.so is pycairo, not the cairo C library (no cairo CPE)."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/python3.12/site-packages/cairo/_cairo.cpython-312-x86_64-linux-gnu.so":
               ELF + b"\x00PyInit__cairo\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    (c,) = [c for c in r.components if c.files]
    assert c.name == "pycairo" and not c.cpe, (c.name, c.cpe)
def test_one_letter_base_name_maps_to_no_cpe(tmp_path: Path):
    """libx7's base name "x" is x265's too: no CPE from a one-letter base."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libx7.so.6.4.0": ELF + b"\x00x7_init\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    (c,) = [c for c in r.components if c.files]
    assert not c.cpe or "x265" not in c.cpe, c.cpe
def test_version_format_subject_naming_the_program():
    """"USB mode daemon version: %s" (usb_moded) and "X File Write Version %s" (xfw) print their own release."""
    from firmbom.compose import compose as C
    assert C._subject_names("USB mode daemon", "usb_acmed")
    assert C._subject_names("X File Write", "xfw")
    assert not C._subject_names("Driver", "acmefig")
    for low, fmt in (("usb_acmed", b"USB mode daemon version: %s\n"), ("xfw", b"X File Write Version %s is an editor.")):
        data = (b"\x00Deprecated option: --old\x000.86.0.68\x00" + fmt + b"\x00Usage: " + low.encode()
                + b"\x00" + low.encode() + b" %s starting\n\x00")
        cs = [(m.start(), m.end(), m.group().decode()) for m in C._C_STRING.finditer(data)]
        assert C.Composer._release_by_own_format(low, cs, data) == "0.86.0.68", low
def test_lone_number_beside_a_name_and_numeric_version_format():
    """qperf prints "qperf %d.%d.%d": its lone "2.5" (a link rate) is no release."""
    from firmbom.compose import compose as C
    data = (b"\x00--version\x00acmeperf %d.%d.%d\n\x008xSDR\x008xQDR\x002.5\x00120\x00SCTP\x00"
            b"acmeperf version %s\n\x00")
    cs = [(m.start(), m.end(), m.group().decode()) for m in C._C_STRING.finditer(data)]
    assert C._distant_own_release("acmeperf", cs, data) is None


def test_document_liberation_series_in_the_name():
    """libvisio-0.1.so.1.0.8 is 0.1.8 for the listed stems only (libglib-2.0.so.0.8400.4 is not 2.0.4)."""
    from firmbom.compose.compose import _major_in_name_release as rel
    assert rel("libvisio-0.1.so.1.0.8") == "0.1.8"
    assert rel("libwpd-0.10.so.10.0.3") == "0.10.3"
    assert rel("libetonyek-0.1.so.1.0.11") == "0.1.11"
    assert rel("libglib-2.0.so.0.8400.4") != "2.0.4"
    assert rel("libsoup-2.4.so.1.11.2") is None


def test_guess_skips_a_file_format_header():
    """masscan writes "masscan/1.1" as its output file's header: the release is 1.3.2."""
    from firmbom.compose.compose import Composer
    g = Composer._guess_version
    strs = ["acmescan/1.1", '%s: unknown file format (expected "acmescan/1.1")\n', "acmescan/1.1\ns:%u\n",
            "Starting acmescan 1.3.2 (http://acme.example) at %s\n"]
    assert g("acmescan", strs) == "1.3.2"
    assert g("acmescan", ["acmescan/1.1", "usage"]) == "1.1"


def test_language_runtime_source_tree_names_no_program(tmp_path: Path):
    """Arch's Rust std ("/usr/src/debug/rust/rustc-1.100.0-src/library/...") is in every Rust program: no release
    of the program; a GHC library's file name beats text inside it."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeredir": ELF + b"\x00acmeredir_main\x00/usr/src/debug/rust/rustc-1.100.0-src/library/"
               b"core/src/fmt/mod.rs\x00" + bytes(400),
               "/usr/lib/libHSacmehtml-1.0.1.2-2ECuZcBgbxfLZZSDI80aad-ghc9.6.7.so":
               ELF + b"\x00acmehtml_init\x00acmehtml 3.2\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["acmeredir"][1] is None, got
    assert got["libHSacmehtml-1.0.1.2-2ECuZcBgbxfLZZSDI80aad-ghc9.6.7.so"] == ("acmehtml", "1.0.1.2"), got


def test_lua_c_module_takes_no_c_library_cpe(tmp_path: Path):
    """A Lua C module is named by its require name (".../lualib/cjson.so" is lua-cjson): no C library's CPE."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/nginx/lualib/cjson.so": ELF + b"\x00luaopen_cjson\x00" + bytes(400),
               "/usr/lib/lua/5.4/zlib.so": ELF + b"\x00luaopen_zlib\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    mods = [c for c in r.components if any(f.endswith(("/cjson.so", "/zlib.so")) for f in c.files)]
    assert mods, [(c.name, c.files) for c in r.components]
    assert all(not c.cpe for c in mods), [(c.name, c.cpe) for c in mods]


def test_minor_release_soname():
    """libdrm's meson real name carries the patch level as its minor: libdrm_intel.so.1.124.0 is 2.4.124; the old
    libtool name libdrm.so.2.4.0 says nothing."""
    from firmbom.compose.compose import _major_in_name_release
    assert _major_in_name_release("libdrm.so.2.124.0") == "2.4.124"
    assert _major_in_name_release("libdrm_intel.so.1.124.0") == "2.4.124"
    assert _major_in_name_release("libdrm.so.2.4.0") is None
    assert _major_in_name_release("libacmedrm.so.2.124.0") is None


def test_sdl_binary_age_real_name():
    """SDL's real name counts 100*minor plus the micro: libSDL2-2.0.so.0.3200.56 is 2.32.56 (sdl2-compat), whatever
    SDL header release it was built against; libSDL2_image-2.0.so.0.800.8 is 2.8.8."""
    from firmbom.compose.compose import _major_in_name_release
    assert _major_in_name_release("libSDL2-2.0.so.0.3200.56") == "2.32.56"
    assert _major_in_name_release("libSDL2_image-2.0.so.0.800.8") == "2.8.8"
    assert _major_in_name_release("libacmegfx-2.0.so.0.800.8") is None


def test_all_nines_is_a_placeholder():
    """gettext-tiny's msgfmt claims GNU gettext "99.9999.9999" so that build scripts accept it: no release."""
    from firmbom.compose.compose import _not_a_release
    assert _not_a_release("99.9999.9999") and _not_a_release("999.999")
    assert not _not_a_release("9.9.9") and not _not_a_release("1.99.9999")


def test_hyperscan_release_after_intel_is_vectorscan(tmp_path: Path):
    """Intel's hyperscan ended at 5.4.2; libhs.so 5.4.8 and later is its fork vectorscan, whose real name is not
    hyperscan's release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/a/usr/lib/libhs.so.5.4.2": ELF + b"\x00hs_scan\x005.4.2 2023-04-19\x00" + bytes(400),
               "/b/usr/lib/libhs.so.5.4.11": ELF + b"\x00hs_scan\x005.4.11 2025-02-08\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.split("/")[-4]: (c.name, c.version) for c in r.components for f in c.files if c.version}
    assert got.get("a") == ("hyperscan", "5.4.2"), got
    assert got.get("b") == ("vectorscan", "5.4.11"), got


def test_gcc_runtime_library_states_gcc_release(tmp_path: Path):
    """GCC's target libraries (libgfortran, libitm, libubsan...) are built by the GCC being built: their own
    "GCC: (GNU) X.Y.Z" comment is GCC's release; libatomic_ops (another project) gets no GCC release from it."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libgfortran.so.5.0.0": ELF + b"\x00_gfortran_st_write\x00GCC: (GNU) 16.2.1 20260810\x00" + bytes(400),
               "/usr/lib/libatomic_ops.so.1.2.0": ELF + b"\x00AO_pause\x00GCC: (GNU) 16.2.1 20260810\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["libgfortran.so.5.0.0"] == ("gcc", "16.2.1"), got
    assert got.get("libatomic_ops.so.1.2.0", (None, None))[0] != "gcc", got


def test_wayland_zero_major_real_name():
    """wayland's libraries carry a zero major and the release's minor and micro: libwayland-client.so.0.22.0 is
    1.22.0; waylandpp's libwayland-client++.so.1.0.0 is not wayland."""
    from firmbom.compose.compose import _major_in_name_release
    assert _major_in_name_release("libwayland-client.so.0.22.0") == "1.22.0"
    assert _major_in_name_release("libwayland-server.so.0.23.1") == "1.23.1"
    assert _major_in_name_release("libwayland-client++.so.1.0.0") is None
    assert _major_in_name_release("libacme-client.so.0.22.0") is None


def test_lcms2_revision_minor_real_name():
    """Little CMS puts the release's minor in the libtool revision: liblcms2.so.2.0.14 is lcms2 2.14."""
    from firmbom.compose.compose import _major_in_name_release
    assert _major_in_name_release("liblcms2.so.2.0.14") == "2.14"
    assert _major_in_name_release("liblcms2.so.2.0.0") is None
    assert _major_in_name_release("libacmecms.so.2.0.14") is None


def test_gnome_binary_age_and_assimp_real_names():
    """GNOME libraries with a hyphenated stem count 100*minor plus micro (libjson-glib-1.0.so.0.1000.8 is 1.10.8);
    assimp's real name is its release."""
    from firmbom.compose.compose import _major_in_name_release, _release_named
    assert _major_in_name_release("libjson-glib-1.0.so.0.1000.8") == "1.10.8"
    assert _major_in_name_release("libgdk_pixbuf-2.0.so.0.4400.8") == "2.44.8"
    assert _major_in_name_release("libacme-glib-1.0.so.0.1000.8") is None
    assert _release_named("libassimp")


def test_real_name_release_goes_to_the_more_specific_project(tmp_path: Path):
    """libminizip-ng.so.4.2.2 holds minizip's API and has "minizip" in its name, but minizip-ng's longer file hint
    names it: minizip-ng 4.2.2, no minizip."""
    img = tmp_path / "img.tar"
    api = b"\x00".join([b"unzOpen", b"unzClose", b"unzReadCurrentFile", b"unzGoToFirstFile", b"zipOpen", b"zipClose"])
    _tar(img, {"/usr/lib/libminizip-ng.so.4.2.2": ELF + b"\x00" + api + b"\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    names = {(c.name, c.version) for c in r.components if c.files}
    assert ("minizip-ng", "4.2.2") in names, names
    assert not any(n == "minizip" for n, _ in names), names


def test_more_release_named_libraries():
    """CMake/qmake projects whose real name is the release, and GNOME binary-age names (whose API series is the
    release's major; template-glib's "-1.0" is not, so it is not listed)."""
    from firmbom.compose.compose import _major_in_name_release, _release_named
    assert _release_named("libcpptrace") and _release_named("libqwt-qt5") and _release_named("libfltk")
    assert _major_in_name_release("libgraphene-1.0.so.0.1000.8") == "1.10.8"
    assert _major_in_name_release("libtemplate_glib-1.0.so.0.4000.0") is None


def test_usage_text_headed_by_name_and_version_slot(tmp_path: Path):
    """"acmeprobe: a NetFlow probe. Version %s\nUsage: ..." opens a long usage text; the release stored just before
    it is the program's."""
    img = tmp_path / "img.tar"
    usage = b"acmeprobe: a NetFlow probe. Version %s\nUsage: acmeprobe [options] remote:port\n" + \
        b"\t-h\tDisplay this help\n" * 30
    _tar(img, {"/usr/sbin/acmeprobe": ELF + b"\x00acmeprobe_main\x002.3\x00" + usage + b"\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["acmeprobe"][1] == "2.3", got


def test_python_extension_dunder_version(tmp_path: Path):
    """A CPython extension sets its module's __version__ (PyModule_AddStringConstant): the string beside it."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/python3.14/site-packages/_acmebind.cpython-314-x86_64-linux-gnu.so":
               ELF + b"\x00PyInit__acmebind\x00restructuredtext\x00__docformat__\x001.5.1\x00__version__\x00"
               b"_python_version\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {(c.name, c.version) for c in r.components if c.files}
    assert any(v == "1.5.1" for _, v in got), got


def test_hint_release_beside_real_name_number(tmp_path: Path):
    """libjaylink.so.0.2.2 keeps the package's "0.5.0" beside its interface version "0.2.2": the release is the
    one that is not the real name's number."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libjaylink.so.0.2.2": ELF + b"\x00jaylink_init\x000.5.0\x000.2.2\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {(c.name, c.version) for c in r.components if c.files}
    assert ("libjaylink", "0.5.0") in got, got


def test_language_runtime_tree_names_its_own_tools(tmp_path: Path):
    """The runtime's tree is the toolchain's own tools' source (Ubuntu builds cargo in the rustc source package),
    but not a third-party program's."""
    img = tmp_path / "img.tar"
    path = b"/usr/src/debug/rust/rustc-1.100.0-src/library/core/src/fmt/mod.rs\x00"
    _tar(img, {"/usr/bin/cargo": ELF + b"\x00cargo_main\x00" + path + bytes(400),
               "/usr/bin/acmeredir": ELF + b"\x00acmeredir_main\x00" + path + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["cargo"][1] == "1.100.0", got
    assert got["acmeredir"][1] is None, got


def test_php_extension_module_entry_version(tmp_path: Path):
    """A PHP extension's version sits before its build ID ("8.3.37", "API20230831,NTS"); named by its module
    ("gd.so"), it takes no C library's CPE."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/php83/modules/acmegd.so": ELF + b"\x00zm_startup_acmegd\x008.3.37\x00API20230831,NTS\x00"
               + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = [(c.name, c.version, c.cpe) for c in r.components if c.files]
    assert any(v == "8.3.37" for _, v, _ in got), got
    assert all(not cpe for *_, cpe in got), got


def test_binary_age_without_api_minor():
    """"-N.so" as well as "-N.0.so": libdecor-0.so.0.200.3 is 0.2.3, libgweather-4.so.0.400.4 is 4.4.4."""
    from firmbom.compose.compose import _major_in_name_release
    assert _major_in_name_release("libdecor-0.so.0.200.3") == "0.2.3"
    assert _major_in_name_release("libgweather-4.so.0.400.4") == "4.4.4"
    assert _major_in_name_release("libjsonrpc-glib-1.0.so.0.4400.2") is None


def test_release_named_families():
    """Boost's per-library real names carry the release (libboost_atomic.so.1.82.0), as do CMake builds such as
    Thrift's; a SANE backend's need not (hplip's libsane-hpaio.so.1.0.0)."""
    from firmbom.compose.compose import _release_named
    assert _release_named("libboost_atomic") and _release_named("libthrift")
    assert not _release_named("libsane-hpaio")
    assert not _release_named("libacmething")


def test_sdl3_zero_major_real_name():
    """SDL3's libraries keep a zero major: libSDL3_mixer.so.0.2.4 is 3.2.4, libSDL3.so.0.2.10 is 3.2.10."""
    from firmbom.compose.compose import _major_in_name_release
    assert _major_in_name_release("libSDL3_mixer.so.0.2.4") == "3.2.4"
    assert _major_in_name_release("libSDL3.so.0.2.10") == "3.2.10"


def test_binding_module_bundling_a_library_stays_a_component(tmp_path: Path):
    """A Perl XS module bundling a C library (auto/Acme/XS/LibYAML/LibYAML.so holds libyaml) is the binding at its
    XS_VERSION, beside the bundled library -- not the library's own file."""
    img = tmp_path / "img.tar"
    api = b"\x00".join([b"yaml_parser_initialize", b"yaml_emitter_emit", b"yaml_document_get_root_node",
                        b"yaml_parser_parse", b"yaml_emitter_initialize"])
    _tar(img, {"/usr/lib/perl5/vendor_perl/auto/Acme/XS/LibYAML/LibYAML.so":
               ELF + b"\x00" + api + b"\x000.2.4\x00v0.910.0\x00v5.44.0\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {(c.name, c.version) for c in r.components if c.files}
    assert any(v == "0.910.0" for _, v in got), got


def test_language_runtime_tree_not_a_name_prefix(tmp_path: Path):
    """A program whose name only starts with the language's ("rustypaste", "rust-kanban") is not the language's."""
    img = tmp_path / "img.tar"
    path = b"/usr/src/debug/rust/rust-1.99.1-src/library/core/src/fmt/mod.rs\x00"
    _tar(img, {"/usr/bin/rustacme": ELF + b"\x00rustacme_main\x00" + path + bytes(400),
               "/usr/bin/rust-acme": ELF + b"\x00rust_acme_main\x00" + path + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert got["rustacme"][1] is None and got["rust-acme"][1] is None, got


def test_rust_clap_version_before_about_text(tmp_path: Path):
    """A Rust program without an author line packs clap's version straight before its about text ("Cli0.4.2Acme
    static site generator") -- its release; a user agent's "ureq/3.5.1Unexpected bytes ..." is not."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmesite": ELF + b"\x00rust_panic\x00verbose debuggingCli0.4.2Acme static site generator"
               b"GenericPathNotFound\x00" + bytes(400),
               "/usr/bin/acmeget": ELF + b"\x00rust_panic\x00refusedureq/3.5.1Unexpected bytes from server\x00"
               + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got["acmesite"] == "0.4.2" and got.get("acmeget") is None, got


def test_rust_clap_version_before_author(tmp_path: Path):
    """clap's version packed straight before the author line ("acme-tui0.10.2Ann Acme <ann@acme.example>") is the
    program's release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acme-tui": ELF + b"\x00rust_panic\x00(this is a bug)acme-tui0.10.2Ann Acme <ann@acme.example>"
               b"\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got["acme-tui"] == "0.10.2", got


def test_pyo3_module_packed_version(tmp_path: Path):
    """A PyO3 extension module packs its __version__ attribute's name beside its value
    ("unpackb__version__1.13.1AcmeDecodeError"): the module's release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/python3.14/site-packages/acmepack/acmepack.cpython-314-x86_64-linux-gnu.so":
               ELF + b"\x00rust_panic\x00PyInit_acmepack\x00unpackb__version__1.13.1AcmeDecodeError\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got["acmepack.cpython-314-x86_64-linux-gnu.so"] == "1.13.1", got


def test_plugin_directory_modules_state_host_release(tmp_path: Path):
    """A host's plugin modules each stamped with its release as a bare string ("4.12.0.dirty", "2.0.31"): two or
    more modules stating one release, none another, give the group's release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmelogd/libafacme.so": ELF + b"\x00memory exhausted\x00afacme\x004.12.0.dirty\x00" + bytes(400),
               "/usr/lib/acmelogd/libafwidget.so": ELF + b"\x00memory exhausted\x00afwidget\x004.12.0.dirty\x00"
               + bytes(400),
               "/usr/lib/acmelogd/libafplain.so": ELF + b"\x00memory exhausted\x00afplain\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got["libafplain.so"] == "4.12.0", got


def test_rust_about_text_not_after_a_number_or_an_error(tmp_path: Path):
    """A help text ending in a number runs into the version ("Defaults to IPv4" + "0.1.17"), and a constant may run
    into an error message ("version check0.3.0Failed to create base directory"): neither is a release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmescan": ELF + b"\x00rust_panic\x00Defaults to IPv40.1.17A fast configurable acme scanner"
               b"\x00" + bytes(400),
               "/usr/bin/acmedist": ELF + b"\x00rust_panic\x00bwrap for version check0.3.0Failed to create base directory"
               b"\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got.get("acmescan") is None and got.get("acmedist") is None, got


def test_coloured_banner_after_tab_and_newline(tmp_path: Path):
    """A coloured banner the strings split from its escape byte ("\n\t\x1b[1;36macmeslow version 1.10.0" gives
    "[1;36macmeslow version 1.10.0"): the colour code's residue is not part of the name."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeslow": ELF + b"\x00\x00\n\t\x1b[1;36macmeslow version 1.10.0\n - https://acme.example/ -\n"
               b"\x1b[0;34mtest type:\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got["acmeslow"] == "1.10.0", got


def test_slot_named_tool_banner_naming_its_project(tmp_path: Path):
    """A tool prints "%s (AcmeBuzz) %s\n" (its own name as a slot, the project in parentheses) beside the release:
    the project's release."""
    img = tmp_path / "img.tar"
    fmt = b"\x00upem\x00%s: %s\n\x0015.2.0\x00%s (AcmeBuzz) %s\n\x00, \x00"
    _tar(img, {"/usr/bin/acmebuzz": ELF + b"\x00acmebuzz_shape\x00" + fmt + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got["acmebuzz"] == "15.2.0", got


def test_plugin_modules_version_check_of_a_library_is_not_the_release(tmp_path: Path):
    """Modules checking a library's release ("libgcrypt", a message, then "1.10.3": gcry_check_version) state that
    library's release, not their host's."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmering/devel/acme-a.so": ELF + b"\x00libacmecrypt\x00out of memory\x00" + bytes(400),
               "/usr/lib/acmering/devel/acme-b.so": ELF + b"\x00libacmecrypt\x001.10.3\x00padding\x00" + bytes(400),
               "/usr/lib/acmering/devel/acme-c.so": ELF + b"\x00libacmecrypt\x00out of memory\x001.10.3\x00n_padded\x00"
               + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got.get("acme-b.so") is None, got

def test_library_of_another_abi_series_does_not_take_a_siblings_release(tmp_path: Path):
    """libssl.so.1.1 states "OpenSSL 1.1.1w"; libssl.so.3 beside it states no release: another ABI series is
    another release line, so it does not take 1.1.1w."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libssl.so.1.1": ELF + b"\x00OpenSSL 1.1.1w  11 Sep 2023\x00SSL_CTX_new\x00ssl3_read\x00"
               b"OPENSSL_init_ssl\x00" + bytes(400),
               "/usr/lib/libssl.so.3": ELF + b"\x00SSL_CTX_new\x00ssl3_read\x00OPENSSL_init_ssl\x00OpenSSL\x00"
               b"OPENSSL_3.0.0\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got.get("libssl.so.1.1") == "1.1.1w", got
    assert got.get("libssl.so.3") != "1.1.1w", got

def test_plugin_modules_calling_a_version_check_state_no_host_release(tmp_path: Path):
    """Modules importing a library's version check (gcry_check_version) store the release they require, here
    among assertion texts with no library name beside it: not their host's release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmering/devel/acme-a.so": ELF + b"\x00acmecrypt_check_version\x00IS_OBJECT (key)\x00"
               b"1.4.2\x00n_data > 0\x00" + bytes(400),
               "/usr/lib/acmering/devel/acme-b.so": ELF + b"\x00acmecrypt_check_version\x00IS_OBJECT (key)\x00"
               b"1.4.2\x00n_string\x00" + bytes(400),
               "/usr/lib/acmering/devel/acme-c.so": ELF + b"\x00acmecrypt_check_version\x00IS_OBJECT (key)\x00"
               + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got.get("acme-c.so") is None, got

def test_toolchain_runtime_library_is_its_newest_compilers(tmp_path: Path):
    """libgphobos.so records "GCC: (GNU) 13.2.0" from prebuilt objects and "GCC: (GNU) 14.2.1" from the compiler
    that built it: gcc's own runtime library is the newest release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libgphobos.so.5.0.0": ELF + b"\x00GCC: (GNU) 13.2.0\x00GCC: (GNU) 14.2.1\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files if c.name == "gcc"}
    assert got.get("libgphobos.so.5.0.0") == "14.2.1", got

def test_snapcast_release_stored_before_its_programs_name(tmp_path: Path):
    """snapclient stores "0.35.0" right before "Snapclient" (the two arguments of its about text)."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/snapclient": ELF + b"\x00type must be number\x000.35.0\x00Snapclient\x00lsb_release -d\x00"
               b"3.11.2\x00json parse error\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    assert [(c.name, c.version) for c in r.components if c.name == "snapcast"] == [("snapcast", "0.35.0")], \
        [(c.name, c.version) for c in r.components]

def test_plugin_modules_sharing_a_compiled_in_library_state_no_host_release(tmp_path: Path):
    """Two plugins each compiling in the same library hold its "0.29.0" among the same strings every time: that
    library's release, not their host's (a host stamps its release beside each module's own strings)."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmeide/plugins/libwelcome.so": ELF + b"\x00welcome page\x00Recent1/%1\x00QFileInfo\x00"
               b"0.29.0\x00 data-sourcepos=\x00</ul>\x00" + bytes(400),
               "/usr/lib/acmeide/plugins/libmarkdown.so": ELF + b"\x00markdown view\x00Recent1/%1\x00QFileInfo\x00"
               b"0.29.0\x00 data-sourcepos=\x00</ul>\x00" + bytes(400),
               "/usr/lib/acmeide/plugins/libterminal.so": ELF + b"\x00terminal\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got.get("libterminal.so") is None, got

def test_version_line_commented_into_a_written_file_is_the_formats(tmp_path: Path):
    """SimGear writes "# FGFS Scenery\n" then "# Version %s\n" with "0.4": the scenery file format's version, not
    the library's release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libAcmeGearCore.so.2024.1.3": ELF + b"\x00Output file = \x00points = \x00# ACME Scenery\n"
               b"\x000.4\x00# Version %s\n\x00%a %b %d %H:%M:%S %Z %Y\x00# Created %s\n\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got.get("libAcmeGearCore.so.2024.1.3") != "0.4", got

def test_banner_split_into_code_immediates_is_not_a_release(tmp_path: Path):
    """x86-64 code loads "zorp 1.4" as an 8-byte immediate and the next instruction's REX prefix reads as "H":
    "zorp 1.4H" is a fragment of the banner "zorp 1.47.0", stated whole in the program's data."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/zorp": ELF + b"\x00\x48\xb8zorp 1.4H\x89\x45\xd0\xc7\x45\xd847.0\x00" + bytes(64)
               + b"\x00Showing GUI\x00zorp 1.47.0\x00Init GUI and audio\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got.get("zorp") == "1.47.0", got

def test_bare_number_in_a_table_of_numbers_is_no_release():
    """A hinted program's bare "3.2" among other bare numbers (iw's bitrate steps "0.8", "1.6", "3.2") is a table
    entry; the same number beside words is its release."""
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    table = [(0, "0.8"), (8, "1.6"), (16, "3.2"), (24, "failed to allocate netlink message")]
    assert not [h for h in db.scan_hinted(table, "iw") if h.sig == "iw"]
    alone = [(0, "--version"), (16, "3.2"), (24, "failed to allocate netlink message")]
    assert {(h.sig, h.version) for h in db.scan_hinted(alone, "iw") if h.sig == "iw"} == {("iw", "3.2")}


def test_member_library_version_is_not_its_projects_release(tmp_path: Path):
    """util-linux ships libblkid, whose strings keep its own library version ("1.1.0" beside "01-Jun-2021"), the
    release of libblkid.so.1.1.0 and not of util-linux (2.39)."""
    blkid = ELF + b"\x00PART_ENTRY_UUID\x00PART_ENTRY_NAME\x00%s: devno 0x%04llx, type %s\x001.1.0\x0001-Jun-2021\x00" \
        b"atari\x00" + bytes(400)
    got = _versions(tmp_path, {"/usr/lib/libblkid.so.1.1.0": blkid, "/usr/lib/libuuid.so.1.3.0": ELF + bytes(400)})
    assert got.get("libblkid.so.1.1.0") is None, got


def test_libxml2_numeric_version_has_major_two():
    """LIBXML_VERSION_STRING is "20914" for 2.9.14; a "47770" in the library is no 4.77.70."""
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    got = lambda s: {h.version for h in db.scan_hinted([(0, s)], "libxml2.so.2.9.14") if h.sig == "libxml2"}
    assert got("20914") == {"2.9.14"} and got("47770") == set()
