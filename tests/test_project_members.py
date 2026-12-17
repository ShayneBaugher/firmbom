"""Files a project ships besides the one its signature identifies (signature ``members``)."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar

ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\xb7\x00" + bytes(44)


def _elf(text: bytes) -> bytes:
    return ELF + b"\x00" + text + b"\x00" + bytes(600)


def test_unattributed_program_joins_the_identified_project(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libxml2.so.16.1.3": _elf(b"21503"),
               "/usr/bin/xmllint": _elf(b"acme lint front end"),
               "/usr/bin/acme-tool": _elf(b"acme tool")})
    r = scan(img, tmp_path / "w", isolate=False)
    lx = [c for c in r.components if c.name == "libxml2"]
    assert len(lx) == 1 and lx[0].version == "2.15.3", [(c.name, c.version) for c in r.components]
    assert any(f.endswith("/usr/bin/xmllint") for f in lx[0].files)
    assert any(e.method == "project-member" for e in lx[0].evidence)
    assert not any(c.name == "xmllint" for c in r.components)
    assert any(c.name == "acme-tool" for c in r.components)


def test_project_libraries_group_by_file_name_when_unidentified(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libnl-3.so.200.26.0": _elf(b"plain code one"),
               "/usr/lib/libnl-genl-3.so.200.26.0": _elf(b"plain code two"),
               "/usr/bin/xmlcatalog": _elf(b"catalog tool")})  # a program name alone joins nothing
    r = scan(img, tmp_path / "w", isolate=False)
    nl = [c for c in r.components if c.name == "libnl"]
    assert len(nl) == 1 and len(nl[0].files) == 2, [(c.name, c.version, c.files) for c in r.components]
    assert nl[0].version is None and nl[0].properties.get("firmbom:abi_version") == "200.26.0"
    assert nl[0].origin == "open-source" and nl[0].licenses
    assert any(c.name == "xmlcatalog" for c in r.components)


def test_what_string_names_the_program_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/acmed": _elf(b"@(#)acmed build 4.2.1 (2026-10-01) rel-7"),
               "/usr/sbin/acmectl": _elf(b"@(#)libacme-util 9.9.9 linked in")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("acmed") == "4.2.1" and v.get("acmectl") is None, v

def test_release_beside_the_format_that_prints_it(tmp_path: Path):
    """"2.8.5" next to "acmectl version %s": the program's release. Beside another project's version format
    ("acmezlib version %s") it is that project's, and the program stays unversioned."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/acmectl": _elf(b"usage: acmectl\x002.8.5\x00acmectl version %s\n\x00rules"),
               "/usr/bin/acmeplay": _elf(b"-h\x001.2.9\x00%s version %s\nlibacmesnd version %s\n\x00x"),
               "/usr/bin/acmefmt": _elf(b"fmt\x003.4.5\x00acmezlib version %s\n\x00y"),
               "/usr/bin/acmetwo": _elf(b"1.1.1\x00%s version %s\n\x002.2.2\x00acmetwo v%s\n\x00z")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("acmectl") == "2.8.5" and v.get("acmeplay") == "1.2.9", v
    assert v.get("acmefmt") is None and v.get("acmetwo") is None, v  # another project's; two candidates


def test_release_beside_a_multi_line_format_or_written_into_it(tmp_path: Path):
    """A format spanning lines ("\\n-*> Acmelog <*-\\nVersion %s\\n") still sits beside its release (alignment
    padding between them is fine); "%s version 3.0.3\\n" carries the release itself. A release separated from
    the format by other data is not its neighbour."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmelog": _elf(b"usage\x001.2.1\x00\x00\x00\n-*> Acmelog <*-\nVersion %s\n\x00z"),
               "/usr/sbin/acmeparse": _elf(b"-q\x00%s version 3.0.3\nCopyright Acme\n\x00z"),
               "/usr/bin/acmefar": _elf(b"7.7.7\x00\x01\x02\x03\x00%s: Version %s\n\x00z")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("acmelog") == "1.2.1" and v.get("acmeparse") == "3.0.3", v
    assert v.get("acmefar") is None, v


def test_release_opening_the_programs_own_line_or_beside_its_name(tmp_path: Path):
    """"az version 3.2.2\\nPlease report bugs..." opens with the program's name (even a short one) and its
    release; "acmesnipe" beside "2.35.0" are the package name and version constants. A release beside some
    other word is not."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/az": _elf(b"-q\x00az version 3.2.2\nPlease report bugs to Acme.\n\x00z"),
               "/usr/bin/acmesnipe": _elf(b"Auction\x002.35.0\x00acmesnipe\x00Try -h\x00z"),
               "/usr/bin/acmeother": _elf(b"Auction\x004.5.6\x00acmeotherx\x00z")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("az") == "3.2.2" and v.get("acmesnipe") == "2.35.0", v
    assert v.get("acmeother") is None, v


def test_plugins_in_a_directory_named_by_the_release(tmp_path: Path):
    """lib/libacmecam/2.5.30/{canon,nikon}.so: the project's plugins under its release. A kernel module
    directory (lib/modules/6.1.0) names the kernel's release, not a project."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacmecam/2.5.30/canon.so": _elf(b"camera one"),
               "/usr/lib/libacmecam/2.5.30/nikon.so": _elf(b"camera two"),
               "/usr/lib/acmeport/0.12.1/usb1.so": _elf(b"port")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: (c.version, len(c.files)) for c in r.components}
    assert v.get("libacmecam") == ("2.5.30", 2) and v.get("acmeport") == ("0.12.1", 1), v
    cam = next(c for c in r.components if c.name == "libacmecam")
    assert cam.properties.get("firmbom:version_basis") == "install directory"
    assert any(e.method == "install-path" for e in cam.evidence)


def test_plugin_name_constant_and_message_header_give_no_release(tmp_path: Path):
    """A plugin keeps its own name beside its host's version ("acmepw" beside the mail server's "4.98"); a
    nameless "Version: %s" among header formats is a report header, not the program's banner."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmemail/lookups/acmepw.so": _elf(b"Acme mail version %s\n\x004.98\x00acmepw\x00z"),
               "/usr/sbin/acmekim": _elf(b"x\x00User-Agent: %s/%s\n\x000.1\x00Version: %s\n\x00z")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("acmepw") is None and v.get("acmekim") is None, v


def test_release_beside_a_named_format_product_token_or_date(tmp_path: Path):
    """"Acmejo's Own Editor v%s" opens with the program's name; "AcmeVPN/%s" is its product token; a date
    release (20250221) sits beside "Version: %s". Another project's token, or a format that names the program
    but prints another's version, does not count."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmejo": _elf(b"--help\x004.6\x00Acmejo's Own Editor v%s\n\n\x00z"),
               "/usr/sbin/acmevpn": _elf(b"/hosts\x002.19\x00AcmeVPN/%s\x00z"),
               "/usr/bin/acmemap": _elf(b"failed\x0020250221\x00\nVersion: %s\n\x00z"),
               "/usr/bin/acmetok": _elf(b"x\x003.3.3\x00Otherlib/%s\x00z"),
               "/usr/bin/acmeneg": _elf(b"x\x001.2.3\x00acmeneg uses zlib version %s\x00z")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert (v.get("acmejo"), v.get("acmevpn"), v.get("acmemap")) == ("4.6", "2.19", "20250221"), v
    assert v.get("acmetok") is None and v.get("acmeneg") is None, v


def test_source_tree_and_openwrt_build_directory_name_the_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmezq": _elf(b"assert failed\x00acmezq-4.2.1/src/zactor.c\x00x"),
               "/usr/bin/acmehdr": _elf(b"include/acmehdr-2.0/acmehdr/types.h\x00x"),
               "/usr/bin/acmebd": _elf(b"/build/sdk/build_dir/target-x86_64_musl/acmebd-1.7.3=acmebd-1.7.3 -Wall")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("acmezq") == "4.2.1" and v.get("acmebd") == "1.7.3", v
    assert v.get("acmehdr") is None, v


def test_directory_qualified_member_beats_a_bare_file_name(tmp_path: Path):
    """lighttpd/mod_x.so (lighttpd's modules directory) is lighttpd's even though Apache names modules mod_*.so."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/lighttpd": _elf(b"lighttpd/1.4.82 (ssl)"),
               "/usr/lib/lighttpd/mod_acmeauth.so": _elf(b"module code")})
    r = scan(img, tmp_path / "w", isolate=False)
    lt = [c for c in r.components if c.name == "lighttpd"]
    assert len(lt) == 1 and any(f.endswith("/mod_acmeauth.so") for f in lt[0].files), [
        (c.name, c.version, sorted(c.files)) for c in r.components]

def test_script_member_joins_the_identified_project(tmp_path: Path):
    files = {"/usr/bin/openssl": _elf(b"OpenSSL 3.0.13 30 Jan 2024"),
             "/etc/ssl/misc/tsget.pl": b"#!/usr/bin/perl\nprint 1;\n"}
    files.update({f"/usr/bin/acme{i}": _elf(b"acme tool %d" % i) for i in range(30)})  # a managed-looking tree
    img = tmp_path / "img.tar"
    _tar(img, files)
    r = scan(img, tmp_path / "w", isolate=False)
    ossl = [c for c in r.components if c.name == "openssl" and c.type != "cryptographic-asset"]
    assert len(ossl) == 1 and any(f.endswith("/misc/tsget.pl") for f in ossl[0].files), [
        (c.name, sorted(c.files)[:3]) for c in r.components]

def test_symbol_versions_prose_and_rcs_revisions_are_not_releases(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacmesel.so": _elf(b"LIBACMESEL_1.0"),
               "/usr/bin/acmepy": _elf(b"literals are only supported in acmepy 3.6 and greater"),
               "/usr/bin/acmedbg": _elf(b"elements were added post acmedbg 6.8.  The version"),
               "/usr/bin/acmefile": _elf(b"@(#)$File: acmefile.c,v 1.215 2023/05/21 17:08:34"),
               "/usr/bin/acmeok": _elf(b"acmeok version 2.4.1")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("acmeok") == "2.4.1", v
    assert all(v.get(k) is None for k in ("libacmesel", "acmepy", "acmedbg", "acmefile")), v

def test_version_etc_program_release_is_its_only_release_string(tmp_path: Path):
    """gnulib version_etc keeps "GNU coreutils" and a 3-character "9.4" apart; a second release-shaped
    string ("134.5") makes that file's own release unknown rather than wrong, so it joins the
    project's identified release."""
    body = b"\x00".join([b"%s (%s) %s", b"GNU coreutils"] + [b"usage text %d" % i for i in range(50)] + [b"9.4"])
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmels": _elf(body), "/usr/bin/acmestty": _elf(body + b"\x00134.5")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = sorted((c.version or "", sorted(f.rsplit("/", 1)[-1] for f in c.files))
                 for c in r.components if c.name == "coreutils")
    assert got == [("9.4", ["acmels", "acmestty"])], got

def test_version_format_takes_the_only_nul_terminated_release(tmp_path: Path):
    """"lzop %s" prints the release from a separate C string; a release-shaped run of code bytes ("5.9" between
    non-NUL bytes) and an address ("0.0.0.0") are not releases."""
    body = b"\x00".join([b"lzop %s", b"usage: lzop [-dxlthIVL19]", b"1.04", b"0.0.0.0", b"\x8d5.9\x02"])
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/lzop": _elf(body)})
    r = scan(img, tmp_path / "w", isolate=False)
    lz = [c for c in r.components if c.name == "lzop"]
    assert len(lz) == 1 and lz[0].version == "1.04", [(c.name, c.version) for c in r.components]

def test_paths_and_api_series_are_not_releases(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmepy": _elf(b"there is a directory /usr/local/lib/acmepy2.5/site-packages"),
               "/usr/lib/libacmestream.so": _elf(b"acmestream-1.0\x00libacmestream6.0"),
               "/usr/bin/acmereal": _elf(b"acmereal 1.0")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("acmepy") is None and v.get("libacmestream") is None and v.get("acmereal") == "1.0", v

def test_zlib_release_from_its_own_three_character_string(tmp_path: Path):
    """A libz without the deflate copyright banner still holds zlibVersion()'s "1.3"."""
    body = b"\x00".join([b"incorrect header check", b"invalid block type", b"invalid distance too far back",
                         b"invalid stored block lengths", b"1.3", b"stream error"])
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libz.so.1.3": _elf(body)})
    r = scan(img, tmp_path / "w", isolate=False)
    z = [c for c in r.components if c.name == "zlib"]
    assert len(z) == 1 and z[0].version == "1.3", [(c.name, c.version) for c in r.components]

def test_release_after_other_data_counts_when_no_string_is_nul_delimited(tmp_path: Path):
    """flex keeps "2.6.4" right after a table (0xff bytes): with no fully NUL-delimited release in the file,
    that one is its release; with one, the NUL-delimited string wins."""
    from firmbom.analyze.rules.index import lone_release_bytes
    assert lone_release_bytes(b"abc\x00\xff\xff2.6.4\x00rest") == "2.6.4"
    assert lone_release_bytes(b"abc\x00\x8d5.9.1\x00x\x004.3\x00") == "4.3"
    assert lone_release_bytes(b"\x00\xff1.2.3\x00\xfe4.5.6\x00") is None
    # a value beside other bare numbers is a table entry (guard intervals "0.8" "1.6" "3.2"), not a release
    assert lone_release_bytes(b"he-ltf\x000.8\x001.6\x003.2\x00rates\x00\x08\x00\x04\x006.9\x00\x01\x1b") == "6.9"
    assert lone_release_bytes(b"\x00\x012.1.0\x003.2.0\x004.0.0\x00x") is None


def test_signature_library_takes_the_release_its_real_name_carries(tmp_path: Path):
    """libmbedcrypto.so.3.6.6 is Mbed TLS 3.6.6 (data/so_release.json): the signature found without a release
    takes it. A project whose real name carries an ABI number (libxml2.so.16.1.3) does not."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libmbedcrypto.so.3.6.6": _elf(b"MBEDTLS_ERR_ACME\x00mbedtls_ssl_handshake\x00mbedtls_x")})
    r = scan(img, tmp_path / "w", isolate=False)
    mb = [c for c in r.components if c.name == "mbedtls"]
    assert len(mb) == 1 and mb[0].version == "3.6.6", [(c.name, c.version) for c in r.components]
    assert any("real name" in (e.quote or "") for e in mb[0].evidence)


def test_versioned_install_directory_names_the_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeroff": _elf(b"/usr/share/acmeroff/site-font:/usr/share/acmeroff/1.23.0/font:/usr/lib/font")})
    r = scan(img, tmp_path / "w", isolate=False)
    assert {c.name: c.version for c in r.components}.get("acmeroff") == "1.23.0"

def test_unversioned_program_does_not_take_another_builds_release(tmp_path: Path):
    """Two gcc drivers in one image: one states "13.2.1 20231009", the other no release. The second is gcc,
    but not known to be 13.2.1."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/arm-none-eabi-gcc": _elf(b"\x00".join([b"gcc version %s %s", b"13.2.1 20231009", b"2.1.0", b"4.7"])),
               "/usr/bin/x86_64-w64-acme-gcc": _elf(b"\x00".join([b"gcc version %s %s", b"13-posix", b"2.1.0", b"4.7"]))})
    r = scan(img, tmp_path / "w", isolate=False)
    got = sorted((c.version or "", sorted(f.rsplit("/", 1)[-1] for f in c.files)) for c in r.components if c.name == "gcc")
    assert got == [("", ["x86_64-w64-acme-gcc"]), ("13.2.1", ["arm-none-eabi-gcc"])], got

def test_release_shape_is_limited_to_the_projects_own_file_names(tmp_path: Path):
    """"libz" starts libzstd.so.1.5.5 too: zstd's "1.5.5" is not a zlib release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libzstd.so.1.5.5": _elf(b"\x00".join([b"compression level", b"1.5.5", b"dictionary"]))})
    r = scan(img, tmp_path / "w", isolate=False)
    assert not any(c.name == "zlib" for c in r.components), [(c.name, c.version) for c in r.components]

def test_gstreamer_plugin_belongs_to_its_module(tmp_path: Path):
    """A plugin's descriptor names its module's package next to the release: gst-plugins-good 1.20.5, not
    GStreamer core."""
    img = tmp_path / "img.tar"
    desc = (b"1.20.5\x00Acme audio conversion\x00acmeconv\x00Unknown package origin\x00"
            b"GStreamer Good Plug-ins source release\x00gst-plugins-good\x00LGPL\x002022-12-19")
    _tar(img, {"/usr/lib/gstreamer-1.0/libgstacmeconv.so": _elf(desc)})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("gst-plugins-good") == "1.20.5" and "gstreamer" not in v, v

def test_project_program_linking_its_library_joins_the_project(tmp_path: Path):
    """BIND's libraries name its release (libisc-9.18.41.so) and group as the project; its program "named"
    links one and joins. A program of the same name that links none ("rndc" here) stays apart, as does a
    non-member program linking the library."""
    from test_unresolved_needed import elf_needing
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libisc-9.18.41.so": elf_needing("libc.so", soname="libisc-9.18.41.so"),
               "/usr/lib/libdns-9.18.41.so": elf_needing("libisc-9.18.41.so", soname="libdns-9.18.41.so"),
               "/usr/sbin/named": elf_needing("libisc-9.18.41.so", "libdns-9.18.41.so"),
               "/opt/acme/rndc": _elf(b"remote control"),
               "/usr/bin/acmedig": elf_needing("libdns-9.18.41.so")})
    r = scan(img, tmp_path / "w", isolate=False)
    bind = [c for c in r.components if c.name == "bind"]
    assert len(bind) == 1 and bind[0].version == "9.18.41", [(c.name, c.version, c.files) for c in r.components]
    files = {f.rsplit("/", 1)[-1] for f in bind[0].files}
    assert files == {"libisc-9.18.41.so", "libdns-9.18.41.so", "named"}, files

def test_helper_version_from_another_package_is_not_the_package_release(tmp_path: Path):
    """"version: %s from %s (%s)" beside "1.0": a helper's own number inside another package's release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/acmehelper": _elf(b"list\x001.0\x00version: %s from %s (%s)\n\x00z")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("acmehelper") is None, v

def test_bundled_php_extensions_join_php_but_pecl_ones_do_not(tmp_path: Path):
    """php8/ctype.so ships with PHP itself; php8/redis.so is a PECL extension with its own release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/php8-cli": _elf(b"PHP/8.2.29\x00x"),
               "/usr/lib/php8/ctype.so": _elf(b"ctype functions\x00z"),
               "/usr/lib/php8/redis.so": _elf(b"redis client\x00z")})
    r = scan(img, tmp_path / "w", isolate=False)
    php = [c for c in r.components if c.name == "php"]
    assert len(php) == 1 and php[0].version == "8.2.29", [(c.name, c.version) for c in r.components]
    names = {f.rsplit("/", 1)[-1] for f in php[0].files}
    assert "ctype.so" in names and "redis.so" not in names, names

def test_distant_own_release_needs_a_format_naming_the_program():
    """A program's only standalone release counts when a format elsewhere prints a release under its own name
    ("ACME %s, the swiss army knife"); without one, or with two releases, nothing."""
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label="acme"):
        cstrs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cstrs, data)
    body = (b"\x00error scanning %s: \x004.2.0\x00Usage: acme [OPTION]... RULES FILE\x00"
            b"ACME %s, the swiss army knife.\n%s\n\x00")
    assert run(body) == "4.2.0"
    assert run(body.replace(b"ACME %s", b"Tool %s")) is None  # no format names the program
    assert run(body + b"\x01" * 600 + b"\x002.1.0\x00") is None  # two releases: undecided
    assert run(b"\x006.2.6\x00Acme server v=%s sha=%s:%d\x00", "acme-server") == "6.2.6"
    assert run(b"\x001.2.13\x00acme uses zlib version %s\x00") is None  # another project's version

def test_distant_tier_rejects_addresses_and_versionless_name_formats():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label):
        cstrs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cstrs, data)
    assert run(b"\x001.8.5\x00" + b"\x01" * 600 + b"\x00acme-server [%s] %s %s\x00", "acme-server") is None
    assert run(b"\x00127.0.0.1\x00" + b"\x01" * 600 + b"\x00acmed version %s\x00", "acmed") is None

def test_distant_tier_rejects_header_constants_and_prereleases():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label, linked=frozenset()):
        cstrs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cstrs, data, linked=linked)
    body = b"\x00inflate\x001.2.13\x00" + b"\x01" * 600 + b"\x00acmed %s (%s %s) starting\x00"
    assert run(body, "acmed") == "1.2.13"
    assert run(body, "acmed", linked={"1.2.13"}) is None  # libz.so.1.2.13 is linked
    assert run(body + b"\x00inflateInit_\x00", "acmed") is None  # zlib's version-checked call
    assert run(body + b"\x001.1pre18\x00", "acmed") == "1.1pre18"  # the pre-release beside its format
    assert run(body + b"\x00deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly\x00", "acmed") is None
def test_product_token_release_belongs_to_the_token_not_the_program():
    """"acme-httpd/" then "0.15.3" (a User-Agent joined at run time) is that product's release."""
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label):
        cstrs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cstrs, data)
    body = b"\x00User-Agent\x00acme-httpd/\x000.15.3\x00%s %s HTTP/1.1\r\n\x00"
    assert run(body, "acmed") is None
    assert run(body.replace(b"acme-httpd/", b"Content-Type"), "acmed") == "0.15.3"
    assert run(b"\x000.15.3\x00" + b"\x01" * 600 + b"\x00acmed version %s\x00\x00acme-httpd/\x000.15.3\x00",
               "acmed") is None


def test_each_signatures_most_specific_member_pattern_counts(tmp_path: Path):
    """security/pam_oath.so is oath-toolkit's: its directory-qualified member beats Linux-PAM's bare pam_*.so even
    when the same signature also lists the bare file name."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/liboath.so.0.1.3": _elf(b"2.6.5"),
               "/usr/lib/security/pam_oath.so": _elf(b"module code")})
    r = scan(img, tmp_path / "w", isolate=False)
    oa = [c for c in r.components if c.name == "oath-toolkit"]
    assert len(oa) == 1 and oa[0].version == "2.6.5" and any(f.endswith("/pam_oath.so") for f in oa[0].files), [
        (c.name, c.version, sorted(c.files)) for c in r.components]

def test_release_named_library_real_names_beyond_the_signature_set(tmp_path: Path):
    """jsoncpp and Vulkan's loader name their libraries by release; libxml2's real name stays an ABI number."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libjsoncpp.so.1.9.5": _elf(b"json value code"),
               "/usr/lib/libvulkan.so.1.3.275": _elf(b"loader code"),
               "/usr/lib/libxml2.so.16.1.3": _elf(b"parser code")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("libjsoncpp") == "1.9.5" and got.get("libvulkan") == "1.3.275", got
    assert got.get("libxml2") != "16.1.3", got

def test_release_encoded_in_the_real_name():
    """acl and attr pack their release into the libtool revision; tcp_wrappers puts it after a zero major."""
    from firmbom.compose.compose import _major_in_name_release
    assert _major_in_name_release("libacl.so.1.1.2302") == "2.3.2"
    assert _major_in_name_release("libattr.so.1.1.2501") == "2.5.1"
    assert _major_in_name_release("libwrap.so.0.7.6") == "7.6"
    assert _major_in_name_release("libaprutil-1.so.0.6.1") == "1.6.1"
    assert _major_in_name_release("libvirt-gconfig-1.0.so.0.5000.0") == "5.0.0"
    assert _major_in_name_release("libvirt-glib-1.0.so.0.4002.1") == "4.2.1"
    assert _major_in_name_release("libacme-1.0.so.0.5000.0") is None
    assert _major_in_name_release("libKDEGames6.so.6.0.250402") == "25.04.2"
    assert _major_in_name_release("libKMahjongg6.so.6.0.241201") == "24.12.1"
    assert _major_in_name_release("libAcme6.so.6.0.250402") is None
    from firmbom.compose.compose import _release_named
    assert _release_named("libPlasma", "6.3.6") and _release_named("libKSysGuardSensors", "6.3.6")
    assert _release_named("libKSaneCore6", "25.04.2") and not _release_named("libAcmePlasma", "6.3.6")
    assert _major_in_name_release("libacme.so.1.1.2302") is None
    assert _major_in_name_release("libacl.so.1") is None

def test_unidentified_acl_library_takes_its_packed_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacl.so.1.1.2302": _elf(b"acl code"), "/usr/lib/libwrap.so.0.7.6": _elf(b"wrap code")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    # libacl is a member of the acl project: named by the project
    assert got.get("acl") == "2.3.2" and got.get("libwrap") == "7.6", got

def test_member_shared_by_two_projects_joins_the_one_identified(tmp_path: Path):
    """Quagga and FRRouting both ship ripngd: in an image where FRRouting is identified, it is FRRouting's."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libfrr.so.0.0.0": _elf(b"FRRouting 10.2.1 (acme)"),
               "/usr/sbin/ripngd": _elf(b"ripng daemon")})
    r = scan(img, tmp_path / "w", isolate=False)
    frr = [c for c in r.components if c.name == "frr"]
    assert len(frr) == 1 and any(f.endswith("/ripngd") for f in frr[0].files), [
        (c.name, c.version, sorted(c.files)) for c in r.components]


def test_program_and_module_of_the_same_stem_stay_apart(tmp_path: Path):
    """/usr/bin/passwd (shadow) and an Exim lookup module passwd.so are different software."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/passwd": _elf(b"change user password"),
               "/usr/lib/acme/lookups/passwd.so": _elf(b"lookup passwd"),
               "/usr/lib/acme/lookups/cdb.so": _elf(b"lookup cdb"),
               "/usr/lib/acme/lookups/dnsdb.so": _elf(b"lookup dnsdb")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1] if "/usr/bin/" in f else "lookups/" + f.rsplit("/", 1)[-1]: c.name
             for c in r.components for f in c.files}
    assert owner["passwd"] != owner["lookups/passwd.so"], owner
    assert owner["lookups/passwd.so"] == owner["lookups/cdb.so"] == owner["lookups/dnsdb.so"], owner


def test_language_runtimes_own_their_bundled_extension_modules():
    from firmbom.analyze.rules.index import get_database
    db = get_database()

    def member(sid, path):
        parts = path.split("/")
        return any(rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):])) for rx in db.signatures[sid].members)
    assert member("perl", "usr/lib/perl5/5.28/auto/Digest/MD5/MD5.so")
    assert member("perl", "usr/lib/perl5/5.28/auto/Tie/Hash/NamedCapture/NamedCapture.so")
    assert member("perl", "usr/bin/perl5.28.1")
    assert not member("perl", "usr/lib/perl5/vendor_perl/auto/XML/Parser/Expat/Expat.so")
    assert member("python", "usr/lib/python3.11/lib-dynload/_ssl.cpython-311-x86_64-linux-musl.so")
    assert not member("python", "usr/lib/python3.11/site-packages/yaml/_yaml.cpython-311-x86_64-linux-musl.so")
    assert member("ruby", "usr/lib/ruby/3.2/x86_64-linux-gnu/bigdecimal.so")
    assert member("ruby", "usr/lib/ruby/3.2/x86_64-linux-gnu/json/ext/parser.so")
    assert member("ruby", "usr/lib/x86_64-linux-gnu/ruby/3.1.0/enc/euc_jp.so")
    assert not member("ruby", "usr/lib/ruby/gems/3.2/extensions/x86_64-linux-gnu/3.2/debug-1.7.1/debug/debug.so")


def test_elektra_tools_library_names_its_release():
    from firmbom.compose.compose import _release_named
    assert _release_named("libelektratools")


def test_bind_lookup_programs_join_bind(tmp_path: Path):
    """dig, nslookup and host ship with BIND (Debian's bind9-host)."""
    from test_unresolved_needed import elf_needing
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libisc-9.20.30-1-Acme.so": _elf(b"plain isc code"),
               "/usr/bin/host": elf_needing("libisc-9.20.30-1-Acme.so") + b"\x00usage: host [-aCdilrTvVw]\x00"})
    r = scan(img, tmp_path / "w", isolate=False)
    b = [c for c in r.components if c.name == "bind"]
    assert len(b) == 1 and any(f.endswith("/usr/bin/host") for f in b[0].files), \
        [(c.name, c.version, sorted(c.files)) for c in r.components]

def test_several_program_names_of_one_project_group_as_it(tmp_path: Path):
    """acpibin and acpidump side by side are ACPICA's tools even with no release in them; one program name
    alone ("acpixtract" in another directory) joins nothing."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acpibin": _elf(b"acme bin one"), "/usr/bin/acpidump": _elf(b"acme dump two"),
               "/opt/x/acpixtract": _elf(b"acme extract")})
    r = scan(img, tmp_path / "w", isolate=False)
    a = [c for c in r.components if c.name == "acpica"]
    assert len(a) == 1 and len(a[0].files) == 2, [(c.name, c.version, sorted(c.files)) for c in r.components]
    assert not any("/opt/x/" in f for f in a[0].files)

def test_flent_helpers_and_libupnp_samples_group(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/tc_iterate": _elf(b"acme one"), "/usr/bin/wifistats_iterate": _elf(b"acme two"),
               "/usr/bin/tv_device": _elf(b"acme three"), "/usr/bin/tv_ctrlpt": _elf(b"acme four")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: len(c.files) for c in r.components}
    assert got.get("flent") == 2 and got.get("libupnp") == 2, got

def test_projects_whose_names_differ_only_in_digits_stay_apart(tmp_path: Path):
    """open2300's programs (named by a versionless banner) are not open62541, whose library is identified."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libopen62541.so.1.3.6": _elf(b"open62541"),
               "/usr/bin/dump2300": _elf(b"Version %s (C)2003 Kenneth Lavrsen")})
    r = scan(img, tmp_path / "w", isolate=False)
    o = [c for c in r.components if c.name == "open62541"]
    assert o and not any(f.endswith("dump2300") for c in o for f in c.files), \
        [(c.name, c.version, sorted(c.files)) for c in r.components]

def test_member_joins_the_installed_build_not_a_sighting_elsewhere(tmp_path: Path):
    """Apache 2.4 is installed (its own mod_ssl.so states it); a server banner of 2.2 inside another program is a
    sighting. Apache's checkgid and rotatelogs join the installed build."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/apache2/mod_ssl.so": _elf(b"Apache/2.4.57"),
               "/usr/bin/acmehome": _elf(b"Server: Apache/2.2.22 (Unix)"),
               "/usr/sbin/checkgid": _elf(b"acme check"), "/usr/sbin/rotatelogs": _elf(b"acme rotate")})
    r = scan(img, tmp_path / "w", isolate=False)
    a = [c for c in r.components if c.name == "apache-httpd" and c.version == "2.4.57"]
    assert a and any(f.endswith("/usr/sbin/checkgid") for f in a[0].files), \
        [(c.name, c.version, sorted(c.files)) for c in r.components]

def test_bare_apache_token_counts_only_in_apaches_files(tmp_path: Path):
    """"Apache/2.2.22" alone in another program is the Server header it sends; in mod_ssl.so it is Apache's own."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/apache2/mod_ssl.so": _elf(b"Apache/2.4.57"),
               "/usr/bin/acmehome": _elf(b"Apache/2.2.22")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = sorted((c.name, c.version) for c in r.components if c.name == "apache-httpd")
    assert got == [("apache-httpd", "2.4.57")], [(c.name, c.version, sorted(c.files)) for c in r.components]
    from firmbom.analyze.rules import index as S
    assert {h.version for h in S.scan_strings([(0, "Apache/2.4.62 (Debian) Server at %s")])} == {"2.4.62"}

def test_language_recipe_owning_the_modules_own_file_is_that_module(tmp_path: Path):
    """A package database lists lxml's etree.so under the recipe "python3-lxml": lxml's sighting there is that
    package, not a second lxml component."""
    so = "/usr/lib/python3/dist-packages/lxml/etree.cpython-312-x86_64-linux-gnu.so"
    img = tmp_path / "img.tar"
    _tar(img, {"/var/lib/dpkg/status": b"Package: python3-lxml\nStatus: install ok installed\nVersion: 5.0.2-1\n"
               b"Architecture: amd64\n\n",
               "/var/lib/dpkg/info/python3-lxml.list": so.encode() + b"\n",
               so: _elf(b"xmlParseDoc\x002.11.5\x005.0.2")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = [(c.name, c.version) for c in r.components if "lxml" in c.name]
    assert len(got) == 1, [(c.name, c.version, sorted(c.files)) for c in r.components]

def test_member_of_another_release_series_does_not_join(tmp_path: Path):
    """Qt 5.15.10 is identified by libQt5Core; libQt6Charts is Qt 6 and does not join it."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libQt5Core.so.5.15.10": _elf(b"Qt 5.15.10 (x86_64-little_endian-lp64 shared (dynamic) release"),
               "/usr/lib/libQt5Network.so.5.15.10": _elf(b"acme net"),
               "/usr/lib/libQt6Charts.so.6.8.3": _elf(b"acme charts")})
    r = scan(img, tmp_path / "w", isolate=False)
    q = [c for c in r.components if c.name == "qt" and c.version == "5.15.10"]
    files = {f.rsplit("/", 1)[-1] for c in q for f in c.files}
    assert "libQt5Network.so.5.15.10" in files and "libQt6Charts.so.6.8.3" not in files, \
        [(c.name, c.version, sorted(c.files)) for c in r.components]

def test_a_sighting_or_a_crate_of_the_name_does_not_collect_members(tmp_path: Path):
    """"Apache/1.3.4 (Unix)" inside another program is a sighting: Apache's mod_*.so do not join it and take
    no release from it."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeterm": _elf(b"Server: Apache/1.3.4 (Unix)"),
               "/usr/lib/apache2/mod_actions.so": _elf(b"acme actions"),
               "/usr/lib/apache2/mod_alias.so": _elf(b"acme alias")})
    r = scan(img, tmp_path / "w", isolate=False)
    bad = [c for c in r.components if c.version == "1.3.4" and any("mod_" in f for f in c.files)]
    assert not bad, [(c.name, c.version, sorted(c.files)) for c in r.components]


def test_symbol_version_nodes_ranges_and_crate_paths_are_not_releases():
    from firmbom.compose.compose import Composer
    from firmbom.analyze.rules import index as S
    assert Composer._guess_version("libnuma", ["libnuma_1.1"]) is None
    assert Composer._guess_version("libisofs", ["libisofs-1.2.4 to 1.2.8 had a bug with the GPT header"]) is None
    assert not [h for h in S.scan_strings([(0, "/root/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/"
                                                 "keyutils-0.2.3/src/lib.rs")]) if h.sig == "keyutils"]
    db = S.get_database()
    assert [h.version for h in db.scan_hinted([(0, "5.0")], "hostapd") if h.sig == "hostapd"] == []

def test_third_party_apache_modules_are_not_apache(tmp_path: Path):
    """mod_auth_kerb.so installs beside Apache's own modules but is another project."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/apache2/mod_ssl.so": _elf(b"Apache/2.4.57"),
               "/usr/lib/apache2/mod_alias.so": _elf(b"acme alias"),
               "/usr/lib/apache2/mod_auth_kerb.so": _elf(b"acme kerb")})
    r = scan(img, tmp_path / "w", isolate=False)
    a = [c for c in r.components if c.name == "apache-httpd"]
    files = {f.rsplit("/", 1)[-1] for c in a for f in c.files}
    assert "mod_alias.so" in files and "mod_auth_kerb.so" not in files, \
        [(c.name, c.version, sorted(c.files)) for c in r.components]

def test_alsa_plugin_modules_are_not_alsa_lib(tmp_path: Path):
    """alsa-lib is identified; libasound_module_* are alsa-plugins (bluealsa's modules are bluez-alsa's)."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libasound.so.2.0.0": _elf(b"snd_pcm_open\x001.2.14"),
               "/usr/lib/alsa-lib/libasound_module_pcm_oss.so": _elf(b"acme oss"),
               "/usr/lib/alsa-lib/libasound_module_pcm_upmix.so": _elf(b"acme upmix"),
               "/usr/lib/alsa-lib/libasound_module_pcm_bluealsa.so": _elf(b"acme bt")})
    r = scan(img, tmp_path / "w", isolate=False)
    by = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert by["libasound_module_pcm_oss.so"] == "alsa-plugins" and by["libasound_module_pcm_upmix.so"] == "alsa-plugins", by
    assert by["libasound_module_pcm_bluealsa.so"] != "alsa-lib", by

def test_alpine_aports_build_directory_names_source_and_release(tmp_path: Path):
    """abuild compiles in /home/buildozer/aports/<repo>/<aport>/src/<tarball dir>/: the aport is the source, the
    unpacked directory (another name, "acme-tool-2.4.1" for aport acmetool) names the release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmetool": _elf(b"/home/buildozer/aports/community/acmetool/src/acme-tool-2.4.1/src/main.c"),
               "/usr/bin/acmeplus": _elf(b"/home/buildozer/aports/main/acmeplus/src/acmeplus-c++-1.1.0/src/x.c++")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: (c.version, c.properties.get("firmbom:source_package")) for c in r.components}
    assert got.get("acmetool") == ("2.4.1", "acmetool") and got.get("acmeplus") == ("1.1.0", "acmeplus"), got

def test_labelled_lines_print_other_things_releases():
    """"System: %s %s" (uname) and "libacme: %s (compiled with %s)" print what they are labelled with, not the
    program's own release; "Version: %s" and a line labelled with the program's name still do."""
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label="acmemail"):
        cstrs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cstrs, data)
    assert run(b"\x00System: %s %s\x006.5\x00\nlibacme: %s (compiled with %s)\x002.3.7\x00") is None
    assert run(b"\x00Version: %s\x004.1.2\x00") == "4.1.2"
    assert run(b"\x00acmemail: %s %s\x004.1.2\x00") == "4.1.2"

def test_about_dialog_version_property_and_release_slot():
    """gtk_show_about_dialog's ("version", "44.1") pair and "release: %s\\n" beside "5.7" state the program's
    release; an XML declaration's "1.0" beside "version" does not."""
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label="acmeview", **kw):
        cstrs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cstrs, data, **kw)
    assert run(b"\x00artists\x0044.1\x00version\x00website-label\x00") == "44.1"
    assert run(b"\x00encoding\x001.0\x00version\x00UTF-8\x00") is None
    assert run(b"\x00artists\x0044.1\x00version\x00", name_constant=False) is None  # a plug-in's
    assert run(b"\x00could not exec %s\x005.7\x00release: %s\n\x00", "acmewatch") == "5.7"

def test_usage_synopsis_beside_release():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label="acmewm"):
        cstrs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cstrs, data)
    assert run(b"\x00unknown error.\n\x00acmewm [-h|-v|-c CONFIG_PATH]\x000.9.10\x00hvc:s:o:\x00") == "0.9.10"
    assert run(b"\x00otherwm [-h|-v]\x000.9.10\x00hvc:s:o:\x00") is None

def test_toolchain_build_directory_is_not_the_programs(tmp_path: Path):
    """libgcc's code linked into a program carries gcc's aports build directory: no release for the program."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmemail": _elf(b"/home/buildozer/aports/main/gcc/src/gcc-14.2.0/libgcc/unwind-dw2.c")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert "acmemail" in got and got["acmemail"] != "14.2.0", got


def test_more_release_slot_shapes():
    """"acmedupe %s%s\\n", "acme-discid %s.\\n" and gnulib's "GNU acmemash" beside the release."""
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label):
        cstrs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cstrs, data)
    assert run(b"\x00block+extent\x000.15.1\x00acmedupe %s%s\n\x00same\x00", "acmedupe") == "0.15.1"
    assert run(b"\x00--version\x001.4\x00acme-discid %s.\n\x00--musicbrainz\x00", "acme-discid") == "1.4"
    assert run(b"\x00A. Author, B. Author\x001.9\x00GNU acmemash\x00", "acmemash") == "1.9"
    assert run(b"\x00A. Author\x001.9\x00GNU othermash\x00", "acmemash") is None

def test_guess_version_label_punctuation():
    from firmbom.compose.compose import Composer
    assert Composer._guess_version("acmethumb", ["acmethumb version: 2.2.3"]) == "2.2.3"
    assert Composer._guess_version("acmetop", ["acmetop, version 0.17"]) == "0.17"
    assert Composer._guess_version("acme2text", ['This is acme2text, version "2.2.3"']) == "2.2.3"
    assert Composer._guess_version("acmetop", ["acmetop, 0.17 widgets"]) is None


def test_real_name_release_confirmed_by_a_string(tmp_path: Path):
    """libacmegl.so.2.2.0 storing "2.2.0" states its release; libacmeif.so.3.0.4 without it, and a 1.0.0
    real name, do not."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacmegl.so.2.2.0": _elf(b"glewInit\x002.2.0\x00GL_VERSION"),
               "/usr/lib/libacmeif.so.3.0.4": _elf(b"acme_if_open\x003.0.5\x00x"),
               "/usr/lib/libacmeone.so.1.0.0": _elf(b"acme_one\x001.0.0\x00x")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("libacmegl") == "2.2.0" and got.get("libacmeif") is None and got.get("libacmeone") is None, got

def test_version_function_release(tmp_path: Path):
    """A library exporting its own version call (acmenav_version) with one stored release states it; another
    project's call, two releases, or a linked library's release do not."""
    from types import SimpleNamespace
    from firmbom.compose.compose import Composer

    def run(syms, body, needed=(), linked=None, label="libacmenav"):
        p = tmp_path / "lib.so"
        p.write_bytes(b"\x7fELF" + bytes(60) + b"\x00" + body + b"\x00" + bytes(64))
        node = SimpleNamespace(fmt="elf", path="/usr/lib/libacmenav.so.4.3.0", size=p.stat().st_size)
        fake = SimpleNamespace(facts=SimpleNamespace(elf=lambda n: {"defined_symbols": syms, "needed": list(needed)}),
                               view=SimpleNamespace(blob_path=lambda n: p),
                               _linked_releases=lambda: linked or {})
        return Composer._version_function_release(fake, node, [label])
    assert run(["acmenav_open", "acmenav_version"], b"acmenav: %s\x006.1.1") == "6.1.1"
    assert run(["acmenav_open", "acmenav_check_version"], b"x\x006.1.1") == "6.1.1"
    assert run(["acmenav_open", "zlibVersion"], b"x\x006.1.1") is None  # not its own call
    assert run(["acmenav_version"], b"x\x006.1.1\x002.0.4") is None  # two releases
    assert run(["acmenav_version"], b"x\x001.2.13", needed=["libz.so.1"],
               linked={"libz.so.1": {"1.2.13"}}) is None  # the linked zlib's

def test_version_function_release_guards(tmp_path: Path):
    """A bare "1.0", or a release the GNOME-numbered real name contradicts, is not the library's."""
    from types import SimpleNamespace
    from firmbom.compose.compose import Composer

    def run(body, path="/usr/lib/libacmenav.so.4.3.0"):
        p = tmp_path / "lib.so"
        p.write_bytes(b"\x7fELF" + bytes(60) + b"\x00" + body + b"\x00" + bytes(64))
        node = SimpleNamespace(fmt="elf", path=path, size=p.stat().st_size)
        fake = SimpleNamespace(facts=SimpleNamespace(elf=lambda n: {"defined_symbols": ["acmenav_check_version"]}),
                               view=SimpleNamespace(blob_path=lambda n: p), _linked_releases=lambda: {})
        return Composer._version_function_release(fake, node, ["libacmenav"])
    assert run(b"x\x001.0") is None
    assert run(b"x\x002.84.4", "/usr/lib/libacmenav-2.0.so.0.8400.4") == "2.84.4"
    assert run(b"x\x001.2.3", "/usr/lib/libacmenav-2.0.so.0.8400.4") is None

def test_heimdal_programs_are_not_mit_krb5(tmp_path: Path):
    """Heimdal and MIT krb5 ship kadmin, kdestroy and kinit; Heimdal's link libkrb5.so.26, MIT's libkrb5.so.3."""
    from test_unresolved_needed import elf_needing
    heim = tmp_path / "heim.tar"
    _tar(heim, {"/usr/bin/kadmin": elf_needing("libkrb5.so.26", "libroken.so.19"),
                "/usr/bin/kdestroy": elf_needing("libkrb5.so.26"),
                "/usr/bin/kinit": elf_needing("libkrb5.so.26")})
    r = scan(heim, tmp_path / "wh", isolate=False)
    names = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert "krb5" not in {names.get(p) for p in ("kadmin", "kdestroy", "kinit")}, names
    mit = tmp_path / "mit.tar"
    _tar(mit, {"/usr/bin/kadmin": elf_needing("libkrb5.so.3", "libk5crypto.so.3"),
               "/usr/bin/kdestroy": elf_needing("libkrb5.so.3"),
               "/usr/bin/kinit": elf_needing("libkrb5.so.3")})
    r = scan(mit, tmp_path / "wm", isolate=False)
    names = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert names.get("kadmin") == "krb5" and names.get("kinit") == "krb5", names

def test_kde_frameworks_libraries_name_their_framework_and_release(tmp_path: Path):
    # KDE Frameworks libraries carry the framework release in their real names and no release string; the
    # library name says which framework ships it (libKF6ConfigCore is kconfig's)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libKF6ConfigCore.so.6.13.0": _elf(b"acme config code"),
               "/usr/lib/libKF6ConfigGui.so.6.13.0": _elf(b"acme config gui code"),
               "/usr/lib/libKF6ColorScheme.so.6.13.0": _elf(b"acme colour code"),
               "/usr/lib/libKChart6.so.3.0.1": _elf(b"acme chart code"),
               "/usr/lib/libAcmeWidgets.so.6.13.0": _elf(b"acme widgets")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("kconfig") == "6.13.0" and got.get("kcolorscheme") == "6.13.0", got
    assert got.get("kdiagram") == "3.0.1", got
    assert not any(n.startswith("libKF6") for n in got), got
    assert got.get("libAcmeWidgets") is None, got  # an unknown library's real name stays an ABI number

def test_release_beside_the_project_name_string_and_release_named_library_families(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/lou_translate": _elf(b"John J. Boyer\x003.33.0\x00Liblouis\x00Usage: %s [OPTIONS] TABLE"),
               "/usr/bin/kiwix-serve": _elf(b"kiwix-tools \x003.7.0\x00Usage:"),
               "/usr/lib/libkmlbase.so.1.3.0": _elf(b"acme kml base"),
               "/usr/lib/libkmldom.so.1.3.0": _elf(b"acme kml dom")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("liblouis") == "3.33.0" and got.get("kiwix-tools") == "3.7.0", got
    assert got.get("libkml") == "1.3.0", got

def test_qt_module_real_name_is_the_qt_release_of_its_series_only(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libQt6Svg.so.6.8.3": _elf(b"acme svg code"),
               "/usr/lib/libQt6Mqtt.so.6.8.3": _elf(b"acme mqtt code")})
    r = scan(img, tmp_path / "w", isolate=False)
    assert {(c.name, c.version) for c in r.components} == {("qt", "6.8.3")}, [(c.name, c.version) for c in r.components]


def test_release_family_pattern_naming_a_series_rejects_other_releases():
    from firmbom.compose.compose import _release_named
    assert _release_named("libQt6Svg", "6.8.3") and _release_named("libKF6ConfigCore", "6.13.0")
    assert not _release_named("libQt6AcmeAddon", "4.2.0")  # a third-party add-on's own release
    assert _release_named("libKF6TextAddonsWidgets", "1.5.4")  # KF family patterns name no series

def test_release_cut_by_a_code_immediate_is_the_full_one(tmp_path: Path):
    # "LMB3.1.10" copied into code as an 8-byte immediate ("LMB3.1.1") and a one-byte store ("0")
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libmodbus.so.5.1.0": _elf(b"\x48\xbbLMB3.1.1\xc6\x42\x08\x30" + bytes(64) + b"\x00LMB3.1.10\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("libmodbus") == "3.1.10", got

def test_gstreamer_plugin_descriptor_makes_the_module_own_the_plugin(tmp_path: Path):
    # a distribution build names the module's package ("gst-plugins-good") after its origin URL, the release
    # a few strings before: the plugin is the module's own file, not a directory of unattributed plugins
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/gstreamer-1.0/libgstacme1.so": _elf(b"1.26.3\x00Acme filter 1\x00acmefilter1\x00"
                                                             b"https://distro.example.org\x00gst-plugins-good\x00LGPL"),
               "/usr/lib/gstreamer-1.0/libgstacme2.so": _elf(b"1.26.3\x00Acme filter 2\x00acmefilter2\x00"
                                                             b"https://distro.example.org\x00gst-plugins-good\x00LGPL")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: (c.version, len(c.files)) for c in r.components}
    assert got.get("gst-plugins-good") == ("1.26.3", 2), got
    assert not any("gstreamer-1.0" in n for n in got), got
def test_lone_releases_and_private_abi_nodes_name_their_project(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/neomutt": _elf(b"unknown error\x00: %s (errno = %d)\x0020250510\x00-%s%s"),
               "/usr/bin/xfwm4": _elf(b"unknown\x004.20.0\x00\tThis is %s version %s (revision %s) for Xfce %s\n"),
               "/usr/lib/libvirt/acme-helper": _elf(b"LIBVIRT_PRIVATE_11.3.0\x00acme helper"),
               "/usr/lib/libvirt/libvirt_iohelper": _elf(b"acme io helper"),
               "/usr/bin/charybdis": _elf(b"acme ircd"),
               "/usr/lib/charybdis/modules/autoload/m_version.so": _elf(b"charybdis-4.1.2\x00VERSION")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: (c.version, len(c.files)) for c in r.components}
    assert got.get("neomutt") == ("20250510", 1) and got.get("xfwm4") == ("4.20.0", 1), got
    assert got.get("libvirt") == ("11.3.0", 2) and got.get("charybdis") == ("4.1.2", 2), got
def test_linked_library_series_header_is_not_the_library_release(tmp_path: Path):
    # libacme exports its version call but stores only libpng's header release, passed to libpng at run time
    from firmbom.compose.compose import _needed_series
    assert _needed_series("libpng16.so.16") == "1.6" and _needed_series("liblua5.4.so.0") == "5.4"
    assert _needed_series("libxml2.so.2") is None and _needed_series("libx264.so.164") is None
def test_hyphenated_program_name_matches_its_spaced_banner(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acme-mail": _elf(b"GTK3\x00Acme Mail 4.3.1\x00--receive-all")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("acme-mail") == "4.3.1", got
def test_library_interface_version_call_is_no_release():
    from firmbom.compose.compose import _ABI_VERSION_CALL, _VERSION_CALL
    assert _VERSION_CALL.fullmatch("Gpm_GetLibVersion") and _ABI_VERSION_CALL.search("Gpm_GetLibVersion")
    assert _ABI_VERSION_CALL.search("Gpm_GetServerVersion")
    assert _ABI_VERSION_CALL.search("acme_abi_version") and not _ABI_VERSION_CALL.search("dvdnav_version")
    assert not _ABI_VERSION_CALL.search("gsasl_check_version") and not _ABI_VERSION_CALL.search("avifVersion")
def test_qmldir_type_entry_is_no_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeexplorer": _elf(b"module org.example.acmeexplorer\nActions 254.0 Actions.qml\n"
                                             b"Acmeexplorer 254.0 Acmeexplorer.qml\nMenu 254.0 Menu.qml\n")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert "acmeexplorer" in got and got["acmeexplorer"] is None, got
def test_own_distribution_build_directory_outranks_a_number_beside_the_name(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeview": _elf(b"acmeview 4.0.0.250402\x00"
                                         b"/home/buildozer/aports/main/acmeview/src/acmeview-25.04.2/src/main.cpp")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("acmeview") == "25.04.2", got
def test_build_directory_version_drops_a_source_tarball_suffix():
    from firmbom.compose.compose import _build_dir_version
    assert _build_dir_version("5.0.2-src") == "5.0.2" and _build_dir_version("2.58.0+dfsg") == "2.58.0"
    assert _build_dir_version("2023-06-05") == "2023-06-05"
def test_release_named_libraries_of_two_series_are_two_builds(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libKF5Attica.so.5.116.0": _elf(b"acme attica five"),
               "/usr/lib/libKF6Attica.so.6.13.0": _elf(b"acme attica six")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = sorted((c.name, c.version, len(c.files)) for c in r.components)
    assert ("attica", "5.116.0", 1) in got and ("attica", "6.13.0", 1) in got, got


def test_another_known_projects_build_directory_is_not_the_programs_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acme-editor": _elf(b"acme editor\x00"
                                            b"/home/buildozer/aports/community/sdl3/src/SDL3-3.2.16/src/gpu/SDL_gpu.c")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("acme-editor") is None, got
def test_build_directory_hash_or_name_part_is_no_release():
    from firmbom.compose.compose import _build_dir_version
    assert _build_dir_version("8b7fdf7c4dd7c84b9749fb06852632265a2111e0") is None
    assert _build_dir_version("3rdparty-2.1.3") is None and _build_dir_version("20230105") == "20230105"

def test_identified_series_leaves_another_series_libraries_their_own_build(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libQt5Core.so.5.15.10": _elf(b"This is the QtCore library version Qt 5.15.10 (x86_64-little_endian-lp64 shared (dynamic) release build; by GCC 14)"),
               "/usr/lib/libQt6Svg.so.6.8.3": _elf(b"acme svg"),
               "/usr/lib/libQt6Mqtt.so.6.8.3": _elf(b"acme mqtt")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = sorted((c.name, c.version) for c in r.components)
    assert ("qt", "5.15.10") in got and ("qt", "6.8.3") in got, got
    assert not any(n.startswith("libQt6") for n, _ in got), got

def test_program_named_by_its_release_takes_that_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeterm-5.0.3": _elf(b"Acmeterm version %s\n\x00usage")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("acmeterm") == "5.0.3", got


def test_valkey_release_beside_its_redis_compatibility_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/valkey-server": _elf(b"Valkey is starting\x00Loading RDB produced by Valkey version %s\x00"
                                              b"405477\x008.1.12\x007.2.4\x0014.2.0\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("valkey") == "8.1.12", got


def test_unzip_release_date_names_its_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/unzip": _elf(b"UnZip %d.%d%d%s of %s, by Info-ZIP.\x0020 April 2009\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("unzip") == "6.0", got

def test_project_table_of_library_real_names_gives_the_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libfreetype.so.6.20.2": _elf(b"FT_Init_FreeType\x00FREETYPE_PROPERTIES\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("freetype") == "2.13.3", got


def test_mutt_release_in_its_system_config_name(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/mutt": _elf(b"Mutt %s (%s)\x00%s/.config\x00muttrc-2.2.14\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("mutt") == "2.2.14", got

def test_one_files_build_directory_does_not_name_a_mixed_directory_group(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmeplug-1.0/acmecamsink.so": _elf(b"/home/buildozer/aports/community/acmecam/src/"
                                                            b"acmecam-25.04.2/src/sink.cpp"),
               "/usr/lib/acmeplug-1.0/libacmecore.so": _elf(b"core elements"),
               "/usr/lib/acmeplug-1.0/libacmeextra.so": _elf(b"extra elements")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = [(c.name, c.version) for c in r.components]
    assert not any(v == "25.04.2" and len(c.files) > 1 for c in r.components for v in [c.version]), got

def test_short_number_module_directory_is_no_prefix_map():
    from firmbom.analyze.detectors.build_paths import vendored_dirs
    buf = b"\x00ice-9/eval.go\x00acmepkg-1.2.3/src/main.c\x00"
    got = {(h[1], h[2]) for h in vendored_dirs(buf, frozenset()) if h[0] == "prefix-map"}
    assert got == {("acmepkg", "1.2.3")}, got

def test_program_named_by_its_api_series_is_no_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acme-launch-1.0": _elf(b"acme launcher\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("acme-launch") is None, got


def test_directory_of_plugins_from_several_build_trees_splits_by_tree(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmepanel/plugins/libbattery.so": _elf(b"/home/buildozer/aports/community/acmepanel-battery/"
                                                                 b"src/acmepanel-battery-1.1.6/panel-plugin/battery.c"),
               "/usr/lib/acmepanel/plugins/libweather.so": _elf(b"/home/buildozer/aports/community/acmepanel-weather/"
                                                                 b"src/acmepanel-weather-0.11.3/panel-plugin/weather.c"),
               "/usr/lib/acmepanel/plugins/libclock.so": _elf(b"clock plugin")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = sorted((c.name, c.version) for c in r.components)
    assert ("acmepanel-battery", "1.1.6") in got and ("acmepanel-weather", "0.11.3") in got, got

def test_standalone_libnsl_and_nss_wrapper_are_not_glibc(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libnsl.so.3.0.0": _elf(b"yp_match"), "/usr/lib/libnss_wrapper.so.0.3.2": _elf(b"nwrap"),
               "/lib/libnss_files.so.2": _elf(b"files"), "/lib/libnsl.so.1": _elf(b"nis")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner.get("libnsl.so.3.0.0") != "glibc" and owner.get("libnss_wrapper.so.0.3.2") != "glibc", owner
    assert owner.get("libnss_files.so.2") == "glibc", owner

def test_fork_states_its_release_in_its_parents_banner_place(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/redict-server": _elf(b"Redict server %s\n\x00Handshakes with the Redict server.\x00"
                                              b"372218\x007.3.6\x00You insist... exiting now.\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("redict") == "7.3.6" and "redis" not in got, got

def test_iptstate_release_beside_its_version_label(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/iptstate": _elf(b"IPTables State Top Version \x002.2.7\x00Usage: iptstate [<options>]\n\n\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("iptstate") == "2.2.7", got

def test_same_series_module_number_is_no_second_build(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libQt5Core.so.5.15.10": _elf(b"This is the QtCore library version Qt 5.15.10 (x86_64-little_endian-lp64 shared (dynamic) release build; by GCC 14)"),
               "/usr/lib/libQt5Contacts.so.5.0.0": _elf(b"acme contacts")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = sorted((c.name, c.version) for c in r.components)
    assert ("qt", "5.0.0") not in got, got

def test_a_known_projects_build_directory_is_the_release_of_its_own_program(tmp_path: Path):
    # moc's program is mocp: the OpenWrt build directory in its recorded prefix-map flag names the project
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/mocp": _elf(b"music player\x00-ffile-prefix-map=/builder/shared-workdir/build/sdk/"
                                     b"build_dir/target-x86_64_musl/moc-2.5.2=moc-2.5.2")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("moc") == "2.5.2", got

def test_cargo_registry_sources_are_no_build_root():
    from firmbom.compose.compose import build_root
    reg = "/home/ci/.cargo/registry/src/index.crates.io-0123456789abcdef/acme-crate-1.2.3/src/lib.rs"
    assert build_root([reg, reg.replace("acme-crate-1.2.3", "acme-other-0.4.0")]) is None
    own = "/home/ci/acme-tool/src/main.rs"
    assert build_root([reg, own]) == "/home/ci/acme-tool"
    assert build_root(["/root/go/pkg/mod/example.com/acme@v1.0.0/src/x.go"]) is None

def test_shared_plugin_directory_files_are_separate_projects(tmp_path: Path):
    # PAM modules, LADSPA plugins and libretro cores from different projects share one directory
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libretro/acmeboy_libretro.so": _elf(b"acme boy core"),
               "/usr/lib/libretro/acmestation_libretro.so": _elf(b"acme station core"),
               "/usr/lib/libretro/acmedrive_libretro.so": _elf(b"acme drive core"),
               "/lib/security/pam_acmeauth.so": _elf(b"acme auth"),
               "/lib/security/pam_acmedir.so": _elf(b"acme dir"),
               "/lib/security/pam_acmeotp.so": _elf(b"acme otp")})
    r = scan(img, tmp_path / "w", isolate=False)
    names = {c.name for c in r.components}
    assert {"libretro-acmeboy", "libretro-acmestation", "pam_acmeauth", "pam_acmeotp"} <= names, names
    assert not any(n.endswith(("lib/libretro", "lib/security")) for n in names), names

def test_xorg_driver_modules_are_their_driver_projects(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/xorg/modules/drivers/acmegpu_drv.so": _elf(b"acme gpu"),
               "/usr/lib/xorg/modules/drivers/acmefb_drv.so": _elf(b"acme fb"),
               "/usr/lib/xorg/modules/drivers/acmevm_drv.so": _elf(b"acme vm"),
               "/usr/lib/xorg/modules/input/acmepad_drv.so": _elf(b"acme pad")})
    r = scan(img, tmp_path / "w", isolate=False)
    names = {c.name for c in r.components}
    assert {"xf86-video-acmegpu", "xf86-video-acmefb", "xf86-input-acmepad"} <= names, names

def test_program_named_past_a_linked_librarys_name_is_its_consumer(tmp_path: Path):
    from firmbom.analyze.detectors.signature_scan import _linked_not_embedded
    from firmbom.analyze.rules.index import get_database, Hit
    sig = get_database().signatures["sqlite"]
    h = Hit("sqlite", "3.49.2", 0, "2025-05-07 10:39:52 17144570b0d96ae63cd6f3edca39e27ebd74925252bbaf6723bcb2f6b4861fb1")
    assert _linked_not_embedded(sig, h, ["libsqlite3.so.0"], "sqlitebrowser")
    assert not _linked_not_embedded(sig, h, ["libsqlite3.so.0"], "sqlite3")
    assert not _linked_not_embedded(sig, h, [], "sqlitebrowser")

def test_luau_is_identified_by_its_exported_namespace():
    from firmbom.analyze.rules.index import get_database
    db = get_database()
    syms = [f"_ZN4Luau{len(n)}{n}4stepEv" for n in ("Lexer", "Parser", "Compiler", "TypeChecker", "Linter")]
    assert {h.sig for h in db.match_exports(syms)} == {"luau"}

def test_two_soname_series_of_one_library_are_two_builds(tmp_path: Path):
    from test_unresolved_needed import elf_needing
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacmejwt.so.2.11.2": elf_needing("libc.so", soname="libacmejwt.so.2"),
               "/usr/lib/libacmejwt.so.14.2.1": elf_needing("libc.so", "libm.so", soname="libacmejwt.so.14")})
    r = scan(img, tmp_path / "w", isolate=False)
    comps = [c for c in r.components if c.name == "libacmejwt"]
    assert sorted(len(c.files) for c in comps) == [1, 1], [(c.name, sorted(c.files)) for c in r.components]

def test_alpine_build_directory_at_string_end_or_after_underscore():
    from firmbom.compose.compose import _ALPINE_BUILD_DIR as rx
    assert rx.search("/home/b/aports/main/acmedbg/src/acmedbg-0.8.0").groups() == ("acmedbg", "0.8.0")
    assert rx.search("/home/b/aports/community/acmedb/src/acmedb-release_26.4.13/src/x.cpp").groups() == \
        ("acmedb", "26.4.13")
    assert rx.search("/home/b/aports/main/acme/src/0001-fix-cve-2023-1234") is None

def test_positional_format_prints_the_programs_release():
    from firmbom.compose.compose import Composer, _C_STRING
    data = b"\x00--version\x001.4.2\x00%1$s %2$s\n\x00usage\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acmecalc", cs, data) == "1.4.2"

def test_about_dialog_property_beside_a_lone_release():
    from firmbom.compose.compose import Composer, _C_STRING
    data = (b"\x00Show the application version\x00authors\x00copyright\x00title\x003.2.1\x00program-name\x00"
            b"license-type\x00")
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acme-monitor", cs, data) == "3.2.1"
    # without the dialog's "version" property the same layout proves nothing
    data2 = data.replace(b"version\x00", b"info\x00")
    cs2 = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data2)]
    assert Composer._release_by_own_format("acme-monitor", cs2, data2) is None

def test_release_beside_the_version_option():
    from firmbom.compose.compose import Composer, _C_STRING
    for data in (b"\x00usage: acmeterm\x00--help text\x002.4.1\x00-v\x00--version\x00acmeterm \x00",
                 b"\x00--client\x00-v\x00--version\x000.9.3\x00-c\x00--other\x00"):
        cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        assert Composer._release_by_own_format("acmeterm", cs, data) in ("2.4.1", "0.9.3")
    # a release between two long options is a value in an option list passed to another program
    data = b"\x00/run/acmed.sock\x00--version\x006.4.1\x00--getconfigfile\x00--listen\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acmed-ui", cs, data) is None

def test_alpine_build_directory_strips_the_aports_own_name():
    from firmbom.compose.compose import _ALPINE_BUILD_DIR as rx
    assert rx.search("/home/b/aports/community/acme_433/src/acme_433-25.02/src/x.c").groups() == ("acme_433", "25.02")

def test_crlf_protocol_line_is_not_a_banner():
    from firmbom.compose.compose import Composer, _C_STRING
    data = b"\x00==== server output: ====\n%s\n\x001.0\x00VER %s [%s-%s %s (%s)]\r\n\x00usage\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acme-ipupdate", cs, data, name_constant=False) is None

def test_quoted_example_setting_is_not_a_release():
    from firmbom.compose.compose import Composer
    assert Composer._guess_version("acmechat", ['/account set me clientid "Acmechat 0.42 (Dev)"']) is None
    assert Composer._guess_version("acmechat", ["Acmechat 0.15.0, a console client"]) == "0.15.0"
def test_name_beside_release_outranks_formats_and_takes_pre_releases():
    from firmbom.compose.compose import Composer, _C_STRING
    data = (b"\x00x86_64-alpine-linux-musl\x001.5beta7\x00acmetrace\x00usage\x00%s %s, %s\n\x001.3\x00"
            b"Compiled with libpcap %s, libnet %s\x00")
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acmetrace", cs, data) == "1.5beta7"
    data2 = b"\x00usage\x001.1.0.\x00acmed\x00acmed - version %s\n\x00"
    cs2 = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data2)]
    assert Composer._release_by_own_format("acmed", cs2, data2) == "1.1.0"

def test_hidden_config_dir_series_is_not_a_release():
    from firmbom.compose.compose import Composer
    assert Composer._guess_version("acmefeeds", ["~/.acmefeeds_1.4"]) is None
def test_libretro_cores_are_their_core_projects(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libretro/acmeboy_libretro.so": _elf(b"acme boy core"),
               "/usr/lib/libretro/acme_snes_libretro.so": _elf(b"acme snes core")})
    r = scan(img, tmp_path / "w", isolate=False)
    names = {c.name for c in r.components}
    assert {"libretro-acmeboy", "libretro-acme-snes"} <= names, names
def test_version_word_joined_to_the_programs_name():
    from firmbom.compose.compose import Composer, _C_STRING
    for data, label, want in ((b"\x00--version\x00acmecheck version \x001.15\x00success\x00", "acmecheck", "1.15"),
                              (b"\x00TEMPDIR: \x00acmesolve\x00 version \x001.9.6\x00License\x00", "acmesolve", "1.9.6"),
                              (b"\x00right\x00acme-controld\x00 version 0.3.8\x00built using GCC \x00", "acme-controld",
                               "0.3.8")):
        cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        assert Composer._release_by_own_format(label, cs, data) == want
    # a version word with another name is not this program's
    data = b"\x00zlib version \x001.3.1\x00usage: acmecheck FILE\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acmecheck", cs, data) != "1.3.1"

def test_member_programs_linking_their_projects_library_give_its_release(tmp_path: Path):
    from test_unresolved_needed import elf_needing
    img = tmp_path / "img.tar"
    tool = elf_needing("libacl.so.1") + b"\x00\x00# owner: %s\x00# group: %s\x002.3.2\x00%s %s -- get file access control lists\n\x00"
    _tar(img, {"/usr/bin/getfacl": tool,
               "/usr/bin/setfacl": elf_needing("libacl.so.1") + b"\x00setfacl helper\x00",
               "/usr/bin/chacl": elf_needing("libacl.so.1") + b"\x00chacl helper\x00"})
    r = scan(img, tmp_path / "w", isolate=False)
    acl = [c for c in r.components if c.name == "acl"]
    assert acl and acl[0].version == "2.3.2", [(c.name, c.version) for c in r.components]
def test_program_with_version_option_and_one_release():
    from firmbom.compose.compose import Composer, _C_STRING
    data = b"\x00--recursive\x00--version\x00No file to process %s\n\x003.6.12\x00vector<bool>::_M_insert_aux\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acmestyle", cs, data) == "3.6.12"
    # without the option a lone number proves nothing
    data2 = data.replace(b"--version", b"--verbose")
    cs2 = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data2)]
    assert Composer._release_by_own_format("acmestyle", cs2, data2) is None
def test_address_beside_the_name_is_not_a_release():
    from firmbom.compose.compose import Composer, _C_STRING
    data = b"\x00/dev/acmemodem\x00127.0.0.1\x00AcmeModem\x00usage\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acmemodem", cs, data) is None

def test_tool_number_before_the_projects_own_slot():
    from firmbom.compose.compose import Composer, _C_STRING
    data = b"\x0076.1\x001.1\x00%s version %s (ACMEICU version %s).\n%s\n\x00usage\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acmeicu", cs, data, name_constant=False) != "1.1"
    assert Composer._release_by_own_format("acmederb", cs, data, name_constant=False) == "1.1"
def test_neighbour_release_forms():
    from firmbom.compose.compose import Composer, _C_STRING, _neighbour_release
    assert _neighbour_release("1.2-r3") == "1.2"
    assert _neighbour_release("v1.9.0") is None and _neighbour_release("v1.9.0", v_prefix=True) == "1.9.0"
    assert _neighbour_release("1.1.0.") == "1.1.0" and _neighbour_release("0.0") is None

    def run(data, label, **kw):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data, **kw)
    assert run(b"\x00Copyright (C) 2004-2012\x001.2-r3\x00acmehelper version %s, %s\n\x00", "acmehelper") == "1.2"
    assert run(b"\x00--help\x00-v\x00--version\x00v1.2.0\x00error: no command\x00", "acmecryptctl") == "1.2.0"
    assert run(b"\x00<file>\x00--version\x00%s 1.9.2\n\x00--help\x00", "acme-to-hash") == "1.9.2"
    assert run(b"\x00usage\x001.1\x00acmeprobe: a NetFlow probe. Version %s\n\x00", "acmeprobe") == "1.1"
    assert run("\x00Failed: %s\x0044.5\x00%s %s, Copyright \u00a9 2001-2022\x00".encode(), "acme-roller") == "44.5"
def test_property_list_and_version_word_after_release():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label, **kw):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data, **kw)
    assert run(b"\x00acme-settings-daemon\x00application.name\x0048.1\x00application.version\x00", "gsd-acme") == "48.1"
    assert run(b"\x00ls-legacy\x004.13\x00 acmelight version \x00 Copyright\x00", "acmelight") == "4.13"
def test_version_etc_and_v_prefixed_release_beside_named_format():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label, **kw):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data, **kw)
    assert run(b"\x00select records\x001.9\x00%s (GNU %s) %s\n\x002010-2020\x00", "acme2rec") == "1.9"
    assert run(b"\x00packet.\x00v2.4\x00AcmeDump %s\x00--quiet\x00", "acmedump") == "2.4"
def test_panel_plugin_named_like_a_library_is_not_that_project(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/cpufreq-info": _elf(b"cpufrequtils 008: cpufreq-info (C) Dominik Brodowski"),
               "/usr/bin/cpufreq-set": _elf(b"cpufreq set tool"),
               "/usr/lib/libcpufreq.so.0": _elf(b"cpufreq library"),
               "/usr/lib/xfce4/panel/plugins/libcpufreq.so": _elf(b"acme panel cpufreq plugin")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = [c.name for c in r.components if any(f.endswith("plugins/libcpufreq.so") for f in c.files)]
    assert owner and owner != ["cpufrequtils"], [(c.name, sorted(c.files)) for c in r.components]

def test_netpbm_members_do_not_swallow_other_pam_programs():
    from firmbom.analyze.rules.index import get_database
    sig = get_database().signatures["netpbm"]
    assert any(rx.fullmatch("pamcut") for rx in sig.members)
    assert any(rx.fullmatch("pngtopam") for rx in sig.members)
    assert not any(rx.fullmatch("pamixer") for rx in sig.members)
def test_member_tool_naming_itself_states_the_tools_release():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label, **kw):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data, **kw)
    data = b"\x00usage\x00acmectlcom Version 1.6\x00--version\x00"
    assert run(data, "acmectlcom") == "1.6"
    assert run(data, "acmectlcom", tool=True) is None
    # a format still prints the project's release under the tool's name
    assert run(b"\x00usage\x002.8.5\x00acmectl version %s\n\x00", "acmectl", tool=True) == "2.8.5"
    # ... unless a later slot names something: the tool's own number then
    data = b"\x001.1\x00%s version %s (ACMELIB version %s).\n%s\n\x00usage\x00"
    assert run(data, "acmederb", tool=True, name_constant=False) is None


def test_distant_release_rejections():
    from firmbom.compose.compose import Composer, _C_STRING, _not_a_release

    def run(data, label):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data)
    assert _not_a_release("802.1x") and _not_a_release("802.11") and not _not_a_release("8.0.2")
    # another thing's version label beside the lone number
    assert run(b"\x00--version\x00Failed to connect\x006.8.2\x00Qt version\x00", "acmeplayer") is None
    assert run(b"\x00--version\x00Failed to connect\x006.8.2\x00usage\x00", "acmeplayer") == "6.8.2"
    # a release printed from numbers: the lone string is a library's
    assert run(b"\x00--version\x00Version: %u.%u.%u %s\n\x00usage\x000.2.2\x00src/api.c\x00", "acmesocks") is None
    # a stated release that is no dotted number, and a library's minimum release
    assert run(b"\x00--version\x00usage\x001.1.90\x00\nacmevpn version 2022-05-17-5c0ea6a3\x00", "acmevpn") \
        == "2022-05-17-5c0ea6a3"
    assert run(b"\x00--version\x00usage\x001.1.90\x00\nacmevpn version 2022-05-17x\x00", "acmevpn") is None
    assert run(b"\x00--version\x00gcry_check_version\x00usage\x001.1.90\x00", "acmevpn") is None


def test_skarnet_projects_are_separate(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/bin/s6-svscan": _elf(b"acme supervise"), "/bin/s6-svc": _elf(b"acme svc"),
               "/bin/s6-rc": _elf(b"acme rc"), "/bin/s6-rc-compile": _elf(b"acme rc compile"),
               "/bin/s6-linux-init": _elf(b"acme init"), "/bin/s6-linux-init-maker": _elf(b"acme maker")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner.get("s6-svc") == "s6" and owner.get("s6-rc-compile") == "s6-rc", owner
    assert owner.get("s6-linux-init-maker") == "s6-linux-init", owner

def test_static_library_inside_member_programs_does_not_block_joining(tmp_path: Path):
    z = b" deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler "
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/orc-contents": _elf(b"acme contents\x00" + z), "/usr/bin/orc-scan": _elf(b"acme scan\x00" + z),
               "/usr/bin/kccachetest": _elf(b"acme cache"), "/usr/bin/kchashmgr": _elf(b"acme hash")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components if c.type != "cryptographic-asset"
             and not c.name.startswith("zlib") for f in c.files}
    assert owner.get("orc-contents") == "apache-orc" and owner.get("orc-scan") == "apache-orc", owner
    assert owner.get("kchashmgr") == "kyotocabinet", owner

def test_more_own_release_layouts():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label, **kw):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data, **kw)
    assert run(b"\x00Error reading input\x003.6.2\x00acmesass: %s\n\x00", "acmesass") == "3.6.2"
    assert run(b"\x00%s: %s\x001.42\x00acmeascii (ACME acmeutils) %s\n\x00", "acmeutils") == "1.42"
    assert run(b"\x00f:z:w:av\x001.5\x00acmegrab - takes screenshots, v%s\n\x00", "acmegrab") == "1.5"
    assert run(b"\x00usage\x00%s 0.16.2\nCopyright (c) 2016 Acme\x00", "acmelint") == "0.16.2"
    assert run(b"\x00Version\x00v4.3.1\x00Adapters\x00", "acmealsa") == "4.3.1"
    # a linked library's release on the other side of a two-slot banner
    data = b"\x00fwrite failed\x005.2.0\x00ACMEMORE version %s (S-Lang version %s)\n\x002.3.3\x00"
    assert run(data, "acmemore") is None
    assert run(data, "acmemore", linked={"2.3.3"}) == "5.2.0"

def test_name_comma_v_slot():
    from firmbom.compose.compose import Composer, _C_STRING
    data = b"\x00--help\x000.8.0\x00acme_calibrator, v%s\n\n\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acme_calibrator", cs, data) == "0.8.0"

def test_version_call_of_a_bundled_component(tmp_path: Path):
    """libacmesass exports its own call and the bundled acmesass2scss's: the lone release may be either's."""
    from types import SimpleNamespace
    from firmbom.compose.compose import Composer
    p = tmp_path / "lib.so"
    p.write_bytes(b"\x7fELF" + bytes(60) + b"\x00x\x001.1.1\x00" + bytes(64))
    node = SimpleNamespace(fmt="elf", path="/usr/lib/libacmesass.so.1.0.0", size=p.stat().st_size)

    def run(syms):
        fake = SimpleNamespace(facts=SimpleNamespace(elf=lambda n: {"defined_symbols": syms, "needed": []}),
                               view=SimpleNamespace(blob_path=lambda n: p), _linked_releases=lambda: {})
        return Composer._version_function_release(fake, node, ["libacmesass"])
    assert run(["libacmesass_version"]) == "1.1.1"
    assert run(["libacmesass_version", "acmesass2scss_version"]) is None
    assert run(["acmesass2scss_version"]) is None


def test_x_server_dash_version_beside_its_version_line():
    from firmbom.compose.compose import Composer, _C_STRING
    data = b"\x00-verbose\x00-version\x00Version 24.1.9\x00The Acme Foundation\x00GLX\x001.4\x00usage %s version\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acmexserver", cs, data) == "24.1.9"

def test_distant_release_guards_stay_narrow():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data)
    # a numeric version format about a file header or another product is no own version line
    assert run(b"\x00--version\x00Detected acmezip version %d.%d file.\n\x00usage\x000.651\x00", "acmezip") == "0.651"
    assert run(b"\x00--version\x00  %s v%u.%u.%u\n\x00usage\x003.56.0\x00", "acmewm") == "3.56.0"
    # a format beside the number is no version label
    assert run(b"\x00--version\x00init Xacme, found version %d.%d error base %d\n\x003.56.0\x00WM_X\x00",
               "acmewm") == "3.56.0"
    # a library check call does not claim a number outside that library's series
    assert run(b"\x00--version\x00gnutls_check_version\x00usage\x0024.2.2\x00", "acmed") == "24.2.2"
    assert run(b"\x00--version\x00gnutls_check_version\x00usage\x003.6.0\x00", "acmed") is None

def test_release_with_suffix_joint_beside_name_format():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data)
    assert run(b"\x00usage\x003.1.0-\x00Acmed %s%s\x00crnl=%d\x00@brief System module.\x001.4.0\x00", "acmed") == "3.1.0"

def test_version_function_pre_release_spelling_the_real_name(tmp_path: Path):
    from types import SimpleNamespace
    from firmbom.compose.compose import Composer

    def run(body, path):
        p = tmp_path / "lib.so"
        p.write_bytes(b"\x7fELF" + bytes(60) + b"\x00" + body + b"\x00" + bytes(64))
        node = SimpleNamespace(fmt="elf", path=path, size=p.stat().st_size)
        fake = SimpleNamespace(facts=SimpleNamespace(elf=lambda n: {"defined_symbols": ["acmenav_get_version"]}),
                               view=SimpleNamespace(blob_path=lambda n: p), _linked_releases=lambda: {})
        return Composer._version_function_release(fake, node, ["libacmenav"])
    body = b"null\x000.99.beta20\x00X11 window\x00Mono 12\x001.3.1\x00%s.tlf"
    assert run(body, "/usr/lib/libacmenav.so.0.99.20") == "0.99.beta20"
    assert run(body, "/usr/lib/libacmenav.so.0.98.20") == "1.3.1"

def test_lone_release_after_bare_version_label():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data)
    assert run(b"\x00usage\x00Version:\x000.8.3\x00%s\t%s\n\x00", "acmeutil") == "0.8.3"
    assert run(b"\x00usage\x00Version:\x000.8.3\x00%s\t%s\n\x001.2.4\x00", "acmeutil") is None  # two releases
    assert run(b"\x00usage\x00Versions\x000.8.3\x00%s\t%s\n\x00", "acmeutil") is None

def test_project_folder_under_lib_is_named_by_the_project(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmed/aggregation.so": _elf(b"acme agg"), "/usr/lib/acmed/battery.so": _elf(b"acme bat"),
               "/usr/lib/acmed/cpu.so": _elf(b"acme cpu")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner.get("cpu.so") == "acmed" and owner.get("battery.so") == "acmed", owner


def test_build_stamp_is_no_release():
    from firmbom.analyze.rules.index import lone_release_bytes
    assert lone_release_bytes(b"\x00usage\x001.5.6\x00acme version : %s\n\x002023.06.07.143001\x00") == "1.5.6"

def test_distant_release_named_in_a_later_slot():
    from firmbom.compose.compose import _C_STRING, _distant_own_release
    data = b"\x00bus gone\x000.24.2\x00started version %s (acme-glib version %s)\x00"
    cs = [(m.start(), m.end(), m.group().decode()) for m in _C_STRING.finditer(data)]
    assert _distant_own_release("acme-glib", cs, data) == "0.24.2"
    assert _distant_own_release("other-glib", cs, data) is None

def test_stated_snapshot_and_whole_number_releases():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data)
    assert run(b"\x00usage\x001.1.90\x00\nacmevpn version 2022-05-17-5c0ea6a3\x00", "acmevpn") == "2022-05-17-5c0ea6a3"
    assert run(b"\x00--help\x00acmed (Acme Tunnelling Daemon) v23 usage:\n\x00Shows\x00", "acmed") == "23"
    assert run(b"\x00--help\x00acmed (Acme Tunnelling Daemon) v23 usage:\n\x00Shows\x00", "other") is None

def test_more_program_suites_are_named_by_their_project(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/vkcube": _elf(b"acme cube"), "/usr/bin/vulkaninfo": _elf(b"acme info"),
               "/usr/bin/jstest": _elf(b"acme js"), "/usr/bin/jscal": _elf(b"acme cal"),
               "/usr/bin/psnup": _elf(b"acme nup"), "/usr/bin/psbook": _elf(b"acme book"),
               "/usr/bin/plctool": _elf(b"acme plc"), "/usr/bin/int6kstat": _elf(b"acme stat")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner.get("vkcube") == "vulkan-tools" and owner.get("jstest") == "linuxconsoletools", owner
    assert owner.get("psnup") == "psutils" and owner.get("plctool") == "open-plc-utils", owner

def test_build_and_sdk_tool_suites(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/kmk": _elf(b"acme make"), "/usr/bin/kmk_sed": _elf(b"acme sed"), "/usr/bin/kDepObj": _elf(b"acme dep"),
               "/usr/bin/analyseplugin": _elf(b"acme an"), "/usr/bin/listplugins": _elf(b"acme list"),
               "/usr/bin/GenFw": _elf(b"acme fw"), "/usr/bin/VolInfo": _elf(b"acme vol")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner.get("kmk_sed") == "kbuild" and owner.get("listplugins") == "ladspa-sdk", owner
    assert owner.get("GenFw") == "edk2", owner

def test_member_tool_literal_release_does_not_version_project():
    from firmbom.compose.compose import Composer, _C_STRING
    data = b"\x00usage\x00%s 1.0\n\x00quality\x00"
    cs = [(m.start(), m.end(), m.group().decode()) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acmetopnm", cs, data) == "1.0"
    assert Composer._release_by_own_format("acmetopnm", cs, data, tool=True) is None

def test_distant_release_of_a_base_program_is_not_own():
    from firmbom.compose.compose import _C_STRING, _distant_own_release
    data = b"\x00--version\x004.2.1\x00%sBased on Acme Make %s:\n\x00%sacmk - acmebuild version %d.%d.%d (r%u)\n\x00"
    cs = [(m.start(), m.end(), m.group().decode()) for m in _C_STRING.finditer(data)]
    assert _distant_own_release("acmebuild", cs, data) is None
    data = b"\x00--version\x004.2.1\x00usage: acmebuild [options]\x00"
    cs = [(m.start(), m.end(), m.group().decode()) for m in _C_STRING.finditer(data)]
    assert _distant_own_release("acmebuild", cs, data) == "4.2.1"

def test_project_module_folder_is_named_by_the_project(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmed/modules/alarm.so": _elf(b"acme alarm"), "/usr/lib/acmed/modules/battery.so":
               _elf(b"acme battery"), "/usr/lib/acmed/modules/cpu.so": _elf(b"acme cpu")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c.name for c in r.components for f in c.files}
    assert owner.get("cpu.so") == "acmed" and owner.get("alarm.so") == "acmed", owner


def test_member_under_a_folder_named_for_the_project_joins_alone(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/heirloom-doctools/bin/col": _elf(b"column filter"),
               "/usr/lib/acme-tools/bin/col": _elf(b"another column filter")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.split(".tar/", 1)[-1].lstrip("/"): c.name for c in r.components for f in c.files}
    assert owner.get("usr/lib/heirloom-doctools/bin/col") == "heirloom-doctools", owner
    assert owner.get("usr/lib/acme-tools/bin/col") != "heirloom-doctools", owner

def test_program_from_package_release_banner():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label):
        cs = [(m.start(), m.end(), m.group().decode("utf-8", "replace")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data, tool=True)
    body = b"\x00invalid argument\x0020211215\x00acmeutils\x00acmeping\x00%s from %s %s\n\x00"
    assert run(body, "acmeping") == "20211215"
    assert run(body, "acmetrace") is None
    assert run(b"\x00invalid argument\x0020211215\x00acmeutils\x00acmeping\x00%s at %s %s\n\x00", "acmeping") is None

def test_programs_in_a_project_folder_under_lib_are_that_projects(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmevm15/bin/FileCheck": _elf(b"check one"), "/usr/lib/acmevm16/bin/FileCheck":
               _elf(b"check two"), "/usr/lib/acmevm16/bin/not": _elf(b"negate")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.split(".tar/", 1)[-1].lstrip("/"): c.name for c in r.components for f in c.files}
    assert owner.get("usr/lib/acmevm15/bin/FileCheck") == "acmevm15", owner
    assert owner.get("usr/lib/acmevm16/bin/FileCheck") == "acmevm16" == owner.get("usr/lib/acmevm16/bin/not"), owner

def test_a_folder_under_lib_leaves_programs_another_signature_claims(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmevm16/bin/clang-16": _elf(b"front end"), "/usr/lib/acmevm16/bin/FileCheck":
               _elf(b"check two"), "/usr/lib/acmevm16/bin/not": _elf(b"negate")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.split(".tar/", 1)[-1].lstrip("/"): c.name for c in r.components for f in c.files}
    assert owner.get("usr/lib/acmevm16/bin/FileCheck") == "acmevm16", owner
    assert owner.get("usr/lib/acmevm16/bin/clang-16") != "acmevm16", owner

def test_a_lone_program_naming_its_project_joins_it(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/hh": _elf(b"\x00# HSTR configuration - add this\x00"), "/opt/b/bin/hh": _elf(b"\x00history\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.split(".tar/", 1)[-1].lstrip("/"): c.name for c in r.components for f in c.files}
    assert owner.get("usr/bin/hh") == "hstr", owner
    assert owner.get("opt/b/bin/hh") != "hstr", owner

def test_member_programs_agreeing_on_a_release_give_the_projects(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/login_duo": _elf(b"\x00login_duo 4.5.6\x00Usage: login_duo [-v]\x00Duo Unix login\x00"),
               "/usr/lib/security/pam_duo.so": _elf(b"\x00pam_duo/4.5.6\x00Duo Unix PAM\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    assert [(c.name, c.version) for c in r.components if c.name == "duo_unix"] == [("duo_unix", "4.5.6")], \
        [(c.name, c.version) for c in r.components]


def test_member_programs_stating_different_numbers_give_no_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/login_duo": _elf(b"\x00login_duo 4.5.6\x00Usage: login_duo [-v]\x00Duo Unix login\x00"),
               "/usr/lib/security/pam_duo.so": _elf(b"\x00pam_duo/1.2\x00Duo Unix PAM\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    assert [c.version for c in r.components if c.name == "duo_unix"] == [None], [(c.name, c.version) for c in r.components]

def test_haskell_install_directory_names_the_release():
    from firmbom.compose.compose import Composer
    strs = ["/usr/lib/x86_64-linux-ghc-9.8.2/base-4.19.1.0", "/usr/libexec/x86_64-linux-ghc-9.8.2/acmegen-2.7.0.1",
            "/usr/lib/x86_64-linux-ghc-9.8.2/acmegen-2.7.0.1-AbCdEfGhIjKlMnOpQrSt-acmegen"]
    assert Composer._guess_version("acmegen", strs) == "2.7.0.1"
    assert Composer._guess_version("acmegen", strs[:1]) is None

def test_a_plugins_own_about_dialog_states_its_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    body = b"\x00copyright\x00website\x00comments\x00program-name\x004.5.6\x00Acme Clock\x00version\x00"
    _tar(img, {"/usr/lib/xfce4/panel/plugins/libacmeclock.so": _elf(body)})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {c.version for c in r.components for f in c.files if f.endswith("libacmeclock.so")}
    assert vs == {"4.5.6"}, [(c.name, c.version) for c in r.components]

def test_a_qt_plugins_metadata_states_the_projects_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    meta = b"\x00\x01\x00Qtqt-project!\x00\x01\x06\x08\x01\xbf\x02vorg.kde.KPluginFactory\xa1gKPlugin\xa2gVersiong25.04.2"
    _tar(img, {"/usr/lib/qt6/plugins/acme/acmepart.so": _elf(meta + b"\x00gWebsite\x00"),
               "/usr/lib/qt6/plugins/acme2/acmeprop.so": _elf(b"\x00\x01\x00Qtqt-project!\x00\xa1gVersionc0.1\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert vs.get("acmepart.so") == "25.04.2" and vs.get("acmeprop.so") is None, vs

def test_an_xorg_drivers_module_record_states_its_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    rec = b"\xc5\xfd\x23\xef\x3a\x02\xdc\x10\x00\x00\xb8\x00\x02\x04\x01\x00X11\x00"
    srv = b"\xc5\xfd\x23\xef\x3a\x02\xdc\x10\x00\x00\xb8\x00\x01\x00\x00\x00X11\x00"
    _tar(img, {"/usr/lib/xorg/modules/drivers/acmevid_drv.so": _elf(b"\x00acmevid\x00" + rec),
               "/usr/lib/xorg/modules/extensions/libacmeext.so": _elf(b"\x00acmeext\x00" + srv)})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert vs.get("acmevid_drv.so") == "2.4.1" and vs.get("libacmeext.so") is None, vs

def test_a_release_beside_the_programs_home_page_or_app_id_is_its_own(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmeviewer": _elf(b"\x00acmeviewer\x00https://acmeviewer.example.org/\x0025.04.2\x00"),
               "/usr/bin/acmecalc": _elf(b"\x00http://acmecalc.example.org\x00A calculator for all\x003.12.1\x00"),
               "/usr/bin/acmeplay": _elf(b"\x00https://www.libfoo.example.org/\x004.5.6\x00play a file now\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert vs.get("acmeviewer") == "25.04.2" and vs.get("acmecalc") == "3.12.1" and vs.get("acmeplay") is None, vs

def test_compiled_in_appstream_metainfo_states_the_programs_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    doc = (b'<?xml version="1.0"?>\n<component type="desktop-application"><id>org.example.Acmeusage</id>'
           b'<releases><release version="46.0" date="2023-03-20"/><release version="45.0"/></releases></component>')
    other = doc.replace(b"Acmeusage", b"Otherapp").replace(b"46.0", b"9.9")
    _tar(img, {"/usr/bin/acme-usage": _elf(b"\x00" + doc + b"\x00"),
               "/usr/bin/acmeplain": _elf(b"\x00" + other + b"\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert vs.get("acme-usage") == "46.0" and vs.get("acmeplain") is None, vs


def test_alpine_build_directory_of_the_programs_own_aport(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acme-menu": _elf(b"\x00/home/buildozer/aports/community/acme-menu/src/acme-menu-r3.2/"
                                          b"src/main.cc\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert vs.get("acme-menu") == "3.2", vs
def test_an_add_on_module_numbered_outside_the_family_series_is_not_its_build(tmp_path: Path):
    # libQt5AcmeUsb.so.0.7.0 borrows Qt's module prefix; its own release is not a Qt 5 release
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libQt5Core.so.5.15.10": _elf(b"This is the QtCore library version Qt 5.15.10 (x86_64-little_endian-lp64 shared (dynamic) release build; by GCC 14)"),
               "/usr/lib/libQt5Svg.so.5.15.10": _elf(b"svg module"),
               "/usr/lib/libQt5AcmeUsb.so.0.7.0": _elf(b"acme usb module")})
    r = scan(img, tmp_path / "w", isolate=False)
    qt = [c for c in r.components if c.name == "qt"]
    assert qt and all(not any(f.endswith("libQt5AcmeUsb.so.0.7.0") for f in c.files) for c in qt), \
        [(c.name, c.version, sorted(c.files)) for c in r.components]
    assert any(f.endswith("libQt5Svg.so.5.15.10") for c in qt for f in c.files)


def test_a_release_beside_the_programs_qt_resource_icon_is_its_own(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmenotes": _elf(b"\x00notes.db\x00:/acmenotes.png\x004.0.0\x00Stable\x00"),
               "/usr/bin/acmedis": _elf(b"\x00analysis\x005.9.9\x00:/img/acmedis.svg\x00Cancel\x00"),
               "/usr/bin/acmeview": _elf(b"\x00:/icons/other.png\x002.3.4\x00Stable\x00"),
               # the release after the name's variant, and a framework's beside the app ID: two, so neither
               "/usr/bin/acmeidx": _elf(b"\x00://assets/acmeidx.png\x00acmeidx-fm\x004.0.0\x00Release\x00"
                                        b"org.example.acmeidx\x006.13.0\x00KIO\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert vs.get("acmenotes") == "4.0.0" and vs.get("acmedis") == "5.9.9" and vs.get("acmeview") is None, vs
    assert vs.get("acmeidx") is None, vs

def test_a_nameless_version_line_or_git_version_format_states_the_release():
    from firmbom.compose.compose import Composer, _C_STRING

    def run(data, label):
        cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
        return Composer._release_by_own_format(label, cs, data)
    assert run(b"\x00Global key daemon\n\nVersion: 2.2.0\nLicense: LGPL\n\x00usage\x00", "acmekeysd") == "2.2.0"
    assert run(b"\x00[...]\x00yes\x00Version: 0.14.2\x00Git info: %s\x00", "acmefm") == "0.14.2"
    assert run(b"\x00error occurred\n\x002.6.3\x00%s, git version: %s\x00", "acmemmsd") == "2.6.3"
    # two different version lines: neither
    assert run(b"\x00Version: 1.2.3\x00other\x00Version: 4.5.6\x00", "acmetwo") is None
    # a header-like version word inside a line, or a bare "x.0", is not the program's release
    assert run(b"\x00MIME-Version: 1.0\nContent-Type: text/plain\n\x00Version: 1.0\x00", "acmemail") is None

def test_a_tcl_package_directory_names_the_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/acmetls1.7.22/acmetls.so": _elf(b"acme tls"),
               "/usr/lib/pgacme3.1/libpgacme3.1.0.so": _elf(b"acme pg"),
               # an API-series plugin folder whose files are named otherwise is no package directory
               "/usr/lib/acmegrl0.3/libgrlother.so": _elf(b"acme grl")})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert vs["acmetls.so"] == ("acmetls", "1.7.22"), vs
    assert vs["libpgacme3.1.0.so"] == ("pgacme", "3.1.0"), vs
    assert vs["libgrlother.so"][1] is None, vs

def test_a_libpurple_plugins_id_beside_its_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/purple-2/acmecarbons.so": _elf(b"\x00core-acme-acmecarbons\x00XMPP Acme Carbons\x000.2.3\x00"
                                                         b"Implements a thing\x00"),
               "/usr/lib/purple-2/acme-sms.so": _elf(b"\x00prpl-acme-sms\x000.1.7\x00Acme SMS\x00"),
               "/usr/lib/purple-2/acmeother.so": _elf(b"\x00prpl-jabber\x002.14.1\x00Jabber\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert vs.get("acmecarbons.so") == "0.2.3" and vs.get("acme-sms.so") == "0.1.7", vs
    assert vs.get("acmeother.so") is None, vs

def test_a_file_whose_stored_copy_cannot_be_read_is_still_listed(tmp_path: Path, monkeypatch):
    # an antivirus blocks reading back a security tool's stored copy (WinError 225 surfaces as EINVAL)
    import builtins
    import hashlib
    import firmbom.extract.engine as engine
    # larger than a small payload (those are identified from memory and never reopened)
    blocked = _elf(b"acme port scanner 1.2.3" + bytes(20000))
    digest = hashlib.sha256(blocked).hexdigest()

    def fake_open(path, *a, **k):
        if digest in str(path):
            raise OSError(22, "Invalid argument", str(path))
        return builtins.open(path, *a, **k)
    monkeypatch.setattr(engine, "open", fake_open, raising=False)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmescan": blocked, "/usr/bin/acmeok": _elf(b"acmeok version 1.0.1")})
    r = scan(img, tmp_path / "w", isolate=False)
    comps = [c for c in r.components if any(f.endswith("usr/bin/acmescan") for f in c.files)]
    assert len(comps) == 1 and comps[0].properties.get("firmbom:unreadable_files") == "1", \
        [(c.name, sorted(c.files)) for c in r.components]
    assert any("content unreadable" in e["error"] for e in r.tree.stats.errors)

def test_an_unreadable_file_named_as_an_identified_component_joins_it(tmp_path: Path, monkeypatch):
    import builtins
    import hashlib
    import firmbom.extract.engine as engine
    blocked = _elf(b"blocked copy")
    digest = hashlib.sha256(blocked).hexdigest()

    def fake_open(path, *a, **k):
        if digest in str(path):
            raise OSError(22, "Invalid argument", str(path))
        return builtins.open(path, *a, **k)
    monkeypatch.setattr(engine, "open", fake_open, raising=False)
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/aircrack-ng": blocked, "/usr/sbin/besside-ng": _elf(b"\x00usage\x001.7.0\x00done\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    own = {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}
    assert own.get("besside-ng", (None, None))[1] and own.get("aircrack-ng") == own.get("besside-ng"), own

def test_release_notes_in_compiled_in_metainfo_are_not_the_release(tmp_path: Path):
    img = tmp_path / "img.tar"
    doc = (b'<?xml version="1.0"?>\n<component type="desktop-application"><id>org.example.AcmeCalls</id>'
           b'<releases><release version="48.2" date="2025-05-01"/>\n    <release version="41.1" date="2021-10-30">\n'
           b'      <description><p>\n            Acme Calls 41.1 release brings updated translations, fixes for the\n'
           b'      </p></description></release></releases></component>')
    _tar(img, {"/usr/bin/acme-calls": _elf(b"\x00" + doc + b"\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert vs.get("acme-calls") == "48.2", vs

def test_postgresql_extension_directory_files_are_separate_projects(tmp_path: Path):
    # Alpine's lib/postgresql17 and Debian's lib/postgresql/17/lib hold extensions from unrelated projects
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/postgresql17/acmegraph.so": _elf(b"acme graph"),
               "/usr/lib/postgresql17/acmecron.so": _elf(b"acme cron"),
               "/usr/lib/postgresql17/acmefdw.so": _elf(b"acme fdw"),
               "/usr/lib/postgresql/17/lib/acmerum.so": _elf(b"acme rum"),
               "/usr/lib/postgresql/17/lib/acmetopn.so": _elf(b"acme topn"),
               "/usr/lib/postgresql/17/lib/acmeuint.so": _elf(b"acme uint")})
    r = scan(img, tmp_path / "w", isolate=False)
    names = {c.name for c in r.components}
    assert {"acmegraph", "acmecron", "acmefdw", "acmerum", "acmetopn", "acmeuint"} <= names, names
    assert not any("postgresql" in n for n in names), names

def test_package_folder_in_language_module_directory_is_named_by_the_package(tmp_path: Path):
    # vendor_perl/AcmeVM/*.so and vendor_perl/AcmeVM/Native/*.so are the AcmeVM distribution's
    img = tmp_path / "img.tar"
    base = "/usr/lib/perl5/vendor_perl/AcmeVM"
    _tar(img, {f"{base}/Array.so": _elf(b"acme array"), f"{base}/Fn.so": _elf(b"acme fn"),
               f"{base}/Util.so": _elf(b"acme util"), f"{base}/Native/Env.so": _elf(b"acme env"),
               f"{base}/Native/Stack.so": _elf(b"acme stack"), f"{base}/Native/Obj.so": _elf(b"acme obj"),
               f"{base}/Sync/Mutex.so": _elf(b"acme mutex"), "/usr/lib/lua/5.1/acmesock/core.so": _elf(b"acme sock")})
    r = scan(img, tmp_path / "w", isolate=False)
    names = {c.name for c in r.components}
    assert {"AcmeVM", "acmesock"} <= names and "Mutex" not in names and "5.1" not in names, names
    assert not any("/" in n for n in names), names

def test_metainfo_id_with_desktop_suffix_names_the_program(tmp_path: Path):
    # older AppStream ids end in ".desktop" (org.example.Acmechat.desktop)
    img = tmp_path / "img.tar"
    doc = (b'<?xml version="1.0"?>\n<component type="desktop"><id>org.example.Acmechat.desktop</id>'
           b'<releases><release version="46.0" date="2024-03-30"/></releases></component>')
    _tar(img, {"/usr/bin/acmechat": _elf(b"\x00" + doc + b"\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    vs = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert vs.get("acmechat") == "46.0", vs

def test_qt_gstreamer_and_gtk_plugin_directories_hold_separate_projects(tmp_path: Path):
    # qt6/plugins/kf6/kio holds several projects' KIO workers; gstreamer-1.0 and GTK's engines likewise
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/qt6/plugins/kf6/kio/acmefish.so": _elf(b"acme fish"),
               "/usr/lib/qt6/plugins/kf6/kio/acmesftp.so": _elf(b"acme sftp"),
               "/usr/lib/qt6/plugins/kf6/kio/acmecd.so": _elf(b"acme cd"),
               "/usr/lib/gstreamer-1.0/libgstacmevaapi.so": _elf(b"acme vaapi"),
               "/usr/lib/gstreamer-1.0/libgstacmeges.so": _elf(b"acme ges"),
               "/usr/lib/gstreamer-1.0/libgstacmertsp.so": _elf(b"acme rtsp"),
               "/usr/lib/gtk-2.0/2.10.0/engines/libacmeglide.so": _elf(b"acme glide"),
               "/usr/lib/gtk-2.0/2.10.0/engines/libacmemurrine.so": _elf(b"acme murrine"),
               "/usr/lib/gtk-2.0/2.10.0/engines/libacmehc.so": _elf(b"acme hc")})
    r = scan(img, tmp_path / "w", isolate=False)
    names = {c.name for c in r.components}
    assert {"acmefish", "acmecd", "libgstacmevaapi", "libacmemurrine"} <= names, names
    assert not any(n.endswith(("kf6/kio", "gstreamer-1.0", "2.10.0/engines")) for n in names), names
def test_a_known_projects_build_directory_named_from_the_library_is_its_release(tmp_path: Path):
    # cpprestsdk's library is libcpprest: the source's name grows from the library's
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libcpprest.so.2.10": _elf(b"http client\x00/home/buildozer/aports/community/cpprestsdk/src/"
                                                    b"cpprestsdk-2.10.19/Release/src/http/client/http_client.cpp"),
               "/usr/bin/acmeedit": _elf(b"editor\x00/home/buildozer/aports/main/sdl3/src/SDL3-3.2.10/src/video/"
                                         b"SDL_video.c")})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert "2.10.19" in (got.get("cpprest"), got.get("libcpprest")), got
    assert got.get("acmeedit") != "3.2.10", got
def _wide(*ss: str) -> bytes:
    return b"\x00\x00" + b"".join(s.encode("utf-16-le") + b"\x00\x00" for s in ss)

def test_qt6_about_data_in_utf16_literals_states_the_release(tmp_path: Path):
    # QStringLiteral text is UTF-16: the release beside the program's name, or beside an author's address in a
    # program whose wide strings name it; a release beside an address alone names nothing
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmecalc": _elf(b"calculator\x00" + _wide("Error", "3.1.4", "acmecalc", "Main")),
               "/usr/bin/acmeview": _elf(b"viewer\x00" + _wide("acmeview", "Open", "general", "2.7.1",
                                                                "dev@acme.example", "Close")),
               "/usr/bin/acmetool": _elf(b"tool\x00" + _wide("Open", "general", "1.9.3", "dev@acme.example")),
               "/usr/bin/adf": _elf(b"disk free\x00" + _wide("view-refresh", "4.2.0", "adf", "Refresh"))})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("acmecalc") == "3.1.4", got
    assert got.get("acmeview") == "2.7.1", got
    assert got.get("acmetool") != "1.9.3", got
    assert got.get("adf") == "4.2.0", got
def test_a_version_report_in_utf16_states_the_programs_release(tmp_path: Path):
    # "2.2.1\nlibacme   2.2.0\nQt      ": the first line is the program's own release, the next its libraries'
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acme-panel": _elf(b"panel\x00" + _wide("preferred_backend",
                                                                 "2.2.1\nlibacme   2.2.0\nQt      ", "Main"))})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {c.name: c.version for c in r.components}
    assert got.get("acme-panel") == "2.2.1", got

def test_a_plugin_two_projects_list_belongs_to_the_one_sighted_in_it(tmp_path: Path):
    """collectd lists every collectd/*.so; collectd-apk lists collectd/apk.so and states its release there."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/collectd": _elf(b"collectd 5.12.0, http://collectd.org"),
               "/usr/lib/collectd/cpu.so": _elf(b"cpu plugin code"),
               "/usr/lib/collectd/apk.so": _elf(b"apk plugin: %s\x00registering plugin apk 0.2.0")})
    r = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in r.components}
    assert by.get("collectd-apk") and by["collectd-apk"].version == "0.2.0", [(c.name, c.version) for c in r.components]
    assert [f for f in by["collectd-apk"].files if f.endswith("/apk.so")]
    assert "apk" not in by
    assert any(f.endswith("/cpu.so") for f in by["collectd"].files)

def test_gear_compact_version_names_the_gear_release():
    from firmbom.compose.compose import _gear_release
    assert _gear_release("1.10.25042") == "25.04.2"
    assert _gear_release("4.2.24121") == "24.12.1"
    # not a Gear month, or not the compact form: unchanged
    assert _gear_release("1.6.25052") == "1.6.25052"
    assert _gear_release("25.04.2") == "25.04.2"
    assert _gear_release("2.1.3") == "2.1.3"

def test_gear_string_forms():
    from firmbom.compose.compose import _GEAR_STRING
    def rel(s):
        m = _GEAR_STRING.fullmatch(s)
        return (m.group(1) or m.group(2)) if m else None
    assert rel("25.04.2") == "25.04.2"
    assert rel(" 24.12.3") == "24.12.3"
    assert rel("6.4.2 (25.04.2)") == "25.04.2"
    # not a Gear month, or a plain three-part release
    assert rel("25.05.2") is None
    assert rel("6.4.2") is None
    assert rel("1.0 (2.0.1)") is None


def test_a_program_name_projects_share_joins_the_one_whose_library_it_links(tmp_path: Path):
    """FRRouting's bgpd needs libfrr.so.0; OpenBGPD's bgpd and the standalone babeld link neither FRRouting's nor
    Quagga's library, so they stay apart even where FRRouting is identified."""
    from test_unresolved_needed import elf_needing
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libfrr.so.0.0.0": _elf(b"FRRouting 10.2.1 (acme)"),
               "/usr/sbin/bgpd": elf_needing("libfrr.so.0", "libc.so"),
               "/opt/acme/sbin/bgpd": elf_needing("libevent.so.7", "libc.so"),
               "/usr/bin/babeld": elf_needing("libc.so")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f: c.name for c in r.components for f in c.files}
    assert owner["img.tar/usr/sbin/bgpd"] == "frr", owner
    assert owner["img.tar/opt/acme/sbin/bgpd"] != "frr", owner
    assert owner["img.tar/usr/bin/babeld"] not in ("frr", "quagga"), owner

def test_name_and_slot_heading_a_format_prints_the_release():
    """"\nAcmeSock - %s\n\n" and "Acmeterm (%s)\nUsage: ..." (a long usage text) beside a short "0.4"; a base64
    alphabet before the release ends in a slash but is no "Name/" product token."""
    from firmbom.compose.compose import Composer, _C_STRING, _LONG_HEAD_FORMAT
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    data = b"\x00" + alphabet + b"\x000.4\x00\nAcmeSock - %s\n\n\x00SIGINT caught!\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acmesock", cs, data) == "0.4"
    usage = b"Acmeterm (%s)\nUsage: %s [options]\n" + b"\tIf no arguments are passed, acmeterm prints the state.\n" * 12
    data = b"\x00ERROR! Unknown parameter: %s\n!\x002.3\x00" + usage + b"\x00Screen %d\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    long_heads = [(m.start(), m.end(), m.group().decode("ascii")) for m in _LONG_HEAD_FORMAT.finditer(data)
                  if m.end() - m.start() > 400]
    assert long_heads
    assert Composer._release_by_own_format("acmeterm", sorted(cs + long_heads), data) == "2.3"
    # another program's name heading the format is not this one's
    assert Composer._release_by_own_format("acmeother", sorted(cs + long_heads), data) is None
def test_about_dialog_stable_branch_release():
    """GNOME Boxes' about dialog sets "48.0-stable": the release of its stable branch."""
    from firmbom.compose.compose import Composer, _C_STRING
    data = b"\x00authors\x00https://acmeboxes.org\x00website\x0048.0-stable\x00version\x00logo-icon-name\x00"
    cs = [(m.start(), m.end(), m.group().decode("ascii")) for m in _C_STRING.finditer(data)]
    assert Composer._release_by_own_format("acme-boxes", cs, data) == "48.0"

def test_release_named_library_whose_name_carries_an_api_series(tmp_path: Path):
    """librevenge-0.0.so.0.0.5: the label drops the API series ("librevenge"), but the file's own stem is
    the release-named one, so the real name is the release, not an ABI version."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/librevenge-0.0.so.0.0.5": _elf(b"plain revenge code"),
               "/usr/lib/libacmeplain-0.2.so.0.2.7": _elf(b"plain acme code")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: (c.version, c.properties.get("firmbom:abi_version")) for c in r.components}
    assert v.get("librevenge") == ("0.0.5", None), v
    assert v.get("libacmeplain", (None, None))[0] is None, v

def test_project_modules_installed_under_its_name_and_release(tmp_path: Path):
    """usr/lib/GraphicsMagick-1.3.45/modules-Q16/coders/*.so: the folder names the project and its release."""
    img = tmp_path / "img.tar"
    from test_unresolved_needed import elf_needing
    _tar(img, {"/usr/bin/gm": elf_needing("libGraphicsMagick.so.3"),
               "/usr/lib/GraphicsMagick-1.3.45/modules-Q16/coders/aai.so": elf_needing("libGraphicsMagick.so.3"),
               "/usr/lib/GraphicsMagick-1.3.45/modules-Q16/coders/art.so": elf_needing("libGraphicsMagick.so.3", "libz.so.1")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("graphicsmagick") == "1.3.45", v

def test_real_name_number_beside_the_package_release_is_the_abi(tmp_path: Path):
    """libjaylink.so.0.2.2 stores "0.5.0" then "0.2.2": the package release, then the library interface number
    its real name carries. The real name's number is not taken as the release."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libacmejay.so.0.2.2": _elf(b"plain\x000.5.0\x000.2.2\x00more"),
               "/usr/lib/libacmeglw.so.2.2.0": _elf(b"plain\x002.2.0\x00more")})
    r = scan(img, tmp_path / "w", isolate=False)
    v = {c.name: c.version for c in r.components}
    assert v.get("libacmejay") is None and v.get("libacmeglw") == "2.2.0", v
def test_version_function_release_beside_an_imported_header_checked_call(tmp_path: Path):
    """libffms2 imports inflateInit_ and passes zlib's "1.3.2": no release; libz itself defines it."""
    from types import SimpleNamespace
    from firmbom.compose.compose import Composer

    def run(body, syms):
        p = tmp_path / "lib.so"
        p.write_bytes(b"\x7fELF" + bytes(60) + b"\x00" + body + b"\x00" + bytes(64))
        node = SimpleNamespace(fmt="elf", path="/usr/lib/libacmeidx.so.5.0.0", size=p.stat().st_size)
        fake = SimpleNamespace(facts=SimpleNamespace(elf=lambda n: {"defined_symbols": syms, "needed": ["libz.so.1"]}),
                               view=SimpleNamespace(blob_path=lambda n: p), _linked_releases=lambda: {})
        return Composer._version_function_release(fake, node, ["libacmeidx"])
    body = b"inflateInit_\x00acmeidx_get_version\x00Out of bounds\x001.3.2\x00Failed to initialize zlib"
    assert run(body, ["acmeidx_get_version"]) is None
    assert run(body, ["acmeidx_get_version", "inflateInit_"]) == "1.3.2"


def test_core_perl_xs_module_under_vendor_perl_is_its_cpan_release(tmp_path: Path):
    """auto/Text/Soundex/Soundex.so under vendor_perl is the CPAN distribution's, not perl's; the same module
    in perl's own tree (core_perl, perl5/5.28) is a perl member."""
    from firmbom.analyze.rules.index import get_database
    from firmbom.compose.compose import Composer
    perl = get_database().signatures["perl"]
    member = Composer._is_member_file
    assert member(perl, "/usr/lib/perl5/5.40/core_perl/auto/List/Util/Util.so")
    assert member(perl, "/usr/lib/perl5/5.28/auto/Fcntl/Fcntl.so")
    assert not member(perl, "/usr/lib/perl5/5.40/vendor_perl/auto/List/Util/Util.so")
    assert not member(perl, "/usr/local/lib/perl5/site_perl/auto/Fcntl/Fcntl.so")
    img = tmp_path / "img.tar"
    xs = b"\x00boot_Text__Soundex\x003.05\x00v5.40.0\x00" + bytes(400)
    _tar(img, {"/usr/lib/perl5/5.40/vendor_perl/auto/Text/Soundex/Soundex.so": ELF + xs})
    r = scan(img, tmp_path / "w", isolate=False)
    (c,) = [c for c in r.components if c.files]
    assert (c.name, c.version) == ("Text::Soundex", "3.05"), (c.name, c.version)

def test_platform_directory_names_no_project(tmp_path: Path):
    """An LLVM runtime in lib/clang/21/lib/linux/ is not the Linux kernel (no linux_kernel CPE)."""
    img = tmp_path / "img.tar"
    d = "/usr/lib/llvm21/lib/clang/21/lib/linux/"
    _tar(img, {d + "libclang_rt.asan-x86_64.so": ELF + b"\x00__asan_init\x00" + bytes(400),
               d + "libclang_rt.ubsan_standalone-x86_64.so": ELF + b"\x00__ubsan_handle\x00" + bytes(400),
               d + "libclang_rt.hwasan-x86_64.so": ELF + b"\x00__hwasan_init\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    for c in r.components:
        if c.files:
            assert c.name != "linux" and "linux_kernel" not in (c.cpe or ""), (c.name, c.cpe)

def test_alpines_ca_certificates_programs_join_ca_certificates(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/sbin/update-ca-certificates": _elf(b"\x00/etc/ca-certificates.conf\x00/etc/ssl/certs/ca-certificates.crt\x00"),
               "/usr/bin/c_rehash": _elf(b"\x00/etc/ssl/certs/ca-certificates.crt\x00rehash\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.split(".tar/", 1)[-1].lstrip("/"): c.name for c in r.components for f in c.files}
    assert owner.get("usr/sbin/update-ca-certificates") == "ca-certificates", owner
    assert owner.get("usr/bin/c_rehash") == "ca-certificates", owner