"""One project sighted apart in one image is one component (corpus A: iproute2 as @None, @0.1 and @6.9.0; perl@None
for /usr/bin/perl beside perl 5.38.x). A release that rests on a lone string and contradicts the release the
project's other files state is rejected; two releases each stated by a banner stay two builds. The images are
invented and built at run time."""

from __future__ import annotations

from firmbom.analyze.rules.index import get_database, lone_release_bytes
from test_a_compose_support import by_name, elf, owner_of, scan_image


def test_release_shape_skips_a_lone_string_of_another_form():
    # tc: the release format, a NUL-delimited "0.1" (a qdisc parameter) and the release after other data
    data = (b"\x00tc utility, iproute2-%s\x00" + b"\x01" * 400 + b"\x000.1\x00" + b"\x01" * 400 +
            b"\xfe\xff6.9.0\x00")
    assert lone_release_bytes(data) == "0.1"
    shape = get_database().signatures["iproute2"].release_form
    assert shape is not None
    assert lone_release_bytes(data, shape=shape) == "6.9.0"


def test_ieee_802_standard_is_no_release():
    data = b"\x00ip utility, iproute2-%s\x00" + b"\x01" * 300 + b"\x00802.1q\x00" + b"\x01" * 300 + b"\x006.9.0\x00"
    assert lone_release_bytes(data) == "6.9.0"


def _iproute2(prog: str, *lone: bytes) -> bytes:
    return elf(f"{prog} utility, iproute2-%s".encode() + b"\0" + b"\0".join(lone))


def test_iproute2_programs_are_one_component(tmp_path):
    comps = scan_image(tmp_path, {
        "/sbin/ip": _iproute2("ip", b"802.1q", b"6.9.0"),
        "/sbin/tc": _iproute2("tc", b"0.1", b"\x01\x02\xfe6.9.0"),
        "/sbin/ss": _iproute2("ss", b"6.9.0"),
        "/sbin/nstat": _iproute2("nstat", b"6.9.0"),
    })
    ip = by_name(comps, "iproute2")
    assert [c.version for c in ip] == ["6.9.0"], [(c.version, c.files) for c in ip]
    assert {f.rsplit("/", 1)[-1] for f in ip[0].files} >= {"ip", "tc", "ss", "nstat"}


def _gnu(prog: str, release: bytes) -> bytes:
    # gnulib's version_etc: the package name and the release are separate strings far apart
    return elf(b"GNU coreutils\0" + b"%s (%s) %s\0" + b"\0" * 300 + release + b"\0" +
               f"Usage: {prog} [OPTION]...".encode())


def test_lone_release_against_the_projects_other_files_is_rejected(tmp_path):
    comps = scan_image(tmp_path, {
        "/usr/bin/cat": _gnu("cat", b"9.1"),
        "/usr/bin/ls": _gnu("ls", b"9.1"),
        "/usr/bin/cp": _gnu("cp", b"9.1"),
        "/usr/bin/stty": _gnu("stty", b"134.5"),
    })
    cu = by_name(comps, "coreutils")
    assert [c.version for c in cu] == ["9.1"], [(c.version, sorted(c.files)) for c in cu]
    assert any(f.endswith("/stty") for f in cu[0].files)
    assert "134.5" in cu[0].properties.get("firmbom:rejected_version", "")


def test_one_lone_release_against_one_other_file_is_not_rejected(tmp_path):
    # Netgear R7000: /bin/ipset's own "6.29" and one kernel module built in ipset-6.30: two builds, not a minority
    comps = scan_image(tmp_path, {
        "/usr/bin/cat": _gnu("cat", b"9.1"),
        "/usr/bin/stty": _gnu("stty", b"134.5"),
    })
    assert sorted(c.version for c in by_name(comps, "coreutils")) == ["134.5", "9.1"]


def _perl(version: str) -> bytes:
    major, minor, patch = version.split(".")
    return elf(f"This is perl {major}, version {minor}, subversion {patch} (v{version}) built for x86_64-linux"
               .encode())


def test_file_named_for_the_project_joins_its_component(tmp_path):
    comps = scan_image(tmp_path, {
        "/usr/bin/perl": elf(b"PERL5LIB\0"),
        "/usr/bin/perl5.38.5": _perl("5.38.5"),
    })
    perl = by_name(comps, "perl")
    assert [c.version for c in perl] == ["5.38.5"], [(c.version, sorted(c.files)) for c in perl]
    assert any(f.endswith("/usr/bin/perl") for f in perl[0].files)
    assert not perl[0].properties.get("firmbom:origin_basis")


def test_two_stated_releases_stay_two_builds(tmp_path):
    comps = scan_image(tmp_path, {
        "/usr/bin/perl5.38.5": _perl("5.38.5"),
        "/usr/bin/perl5.36.0": _perl("5.36.0"),
    })
    assert sorted(c.version for c in by_name(comps, "perl")) == ["5.36.0", "5.38.5"]


def test_copies_in_another_install_root_stay_apart(tmp_path):
    comps = scan_image(tmp_path, {
        "/usr/bin/perl5.38.5": _perl("5.38.5"),
        "/opt/acme/bin/perl": elf(b"PERL5LIB\0"),
    })
    # the program in an application's own tree is not merged into the system perl
    owners = owner_of(comps, "/opt/acme/bin/perl")
    assert owners and all(c.version != "5.38.5" for c in owners)
