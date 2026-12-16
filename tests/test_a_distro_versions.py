"""Versions without a package database: Debian doc-directory changelogs and RPM .gnu_debuglink names
(firmbom.analyze.distro_versions). The trees are invented and built at run time."""

from __future__ import annotations

import gzip
import io
import struct
import tarfile
from pathlib import Path

from firmbom.analyze.distro_versions import (DocIndex, changelog_head, debian_upstream, gzip_first_line,
                                             parse_rpm_debuglink, policy_package_names, related, _sonames_of_file)
from firmbom.analyze.elf import elf_facts
from firmbom.scan import scan


def _changelog(source: str, version: str, dist: str = "bookworm", extra: str = "") -> bytes:
    text = (f"{source} ({version}) {dist}; urgency=medium{extra}\n\n  * Upload.\n\n"
            f" -- Some One <one@example.org>  Mon, 01 Jan 2024 00:00:00 +0000\n\n")
    older = "".join(f"{source} (0.{i}-1) unstable; urgency=low\n\n  * Old upload {i}.\n\n" for i in range(3000))
    return gzip.compress((text + older).encode())


def _tar(path: Path, files: dict[str, bytes], links: dict[str, str] | None = None) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))
        for name, target in (links or {}).items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.type = tarfile.SYMTYPE
            ti.linkname = target
            tf.addfile(ti)


def _elf(sections: dict[str, bytes], machine: int = 62) -> bytes:
    """A little-endian ELF64 shared object holding the named sections, with its section header table."""
    shstr = b"\0"
    names: dict[str, int] = {}
    for name in [".shstrtab", *sections]:
        names[name] = len(shstr)
        shstr += name.encode() + b"\0"
    blobs = [(".shstrtab", shstr)] + list(sections.items())
    body = bytearray()
    offs: dict[str, int] = {}
    for name, data in blobs:
        offs[name] = 64 + len(body)
        body += data
    body += b"\0" * ((-(64 + len(body))) % 8)
    shoff = 64 + len(body)
    shdrs = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for name, data in blobs:
        shdrs.append(struct.pack("<IIQQQQIIQQ", names[name], 3 if name == ".shstrtab" else 1, 0, 0,
                                 offs[name], len(data), 0, 0, 1, 0))
    ehdr = (b"\x7fELF\x02\x01\x01" + bytes(9)
            + struct.pack("<HHIQQQIHHHHHH", 3, machine, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(shdrs), 1))
    return ehdr + bytes(body) + b"".join(shdrs)


def _debuglink(name: str) -> bytes:
    b = name.encode() + b"\0"
    b += b"\0" * ((-len(b)) % 4)
    return b + struct.pack("<I", 0x12345678)


# ---- parsers --------------------------------------------------------------------------------------------

def test_changelog_head_and_gzip_first_line():
    data = _changelog("util-linux", "2.38.1-5+deb12u3")
    assert len(data) > 4096
    line = gzip_first_line(data[:2048])  # only the leading bytes are read
    assert line == "util-linux (2.38.1-5+deb12u3) bookworm; urgency=medium"
    assert changelog_head(line) == ("util-linux", "2.38.1-5+deb12u3", "bookworm")
    assert changelog_head("bash (5.2.15-2+b13) bookworm; urgency=low, binary-only=yes") == \
        ("bash", "5.2.15-2+b13", "bookworm")
    assert changelog_head("busybox (1:1.35.0-4+deb12u1) bookworm-security; urgency=high")[1] == "1:1.35.0-4+deb12u1"
    # an upstream ChangeLog is not a Debian changelog
    assert changelog_head("2024-01-01  Some One  <one@example.org>") is None
    assert changelog_head("Version 1.2 (2020)") is None
    assert gzip_first_line(b"not gzip") is None


def test_policy_package_names():
    assert policy_package_names("libselinux.so.1")[:2] == ["libselinux1", "libselinux1t64"]
    assert "libfoo-2.5-0" in policy_package_names("libfoo-2.5.so.0")
    assert "libglib2.0-0" in policy_package_names("libglib-2.0.so.0")  # the form glib's packages use
    assert "libglib2.0-0t64" in policy_package_names("libglib-2.0.so.0")
    assert policy_package_names("libfoo2.so.1")[:2] == ["libfoo2-1", "libfoo2-1t64"]
    assert "libssl3t64" in policy_package_names("libssl.so.3")
    assert policy_package_names("libcrypto.so.1.1")[0] == "libcrypto1.1"
    assert policy_package_names("libstdc++.so.6")[0] == "libstdc++6"
    assert policy_package_names("libapt-pkg.so.6.0")[0] == "libapt-pkg6.0"
    assert policy_package_names("libfoo_bar.so.4")[0] == "libfoo-bar4"
    assert policy_package_names("libnovers-1.2.so") == ["libnovers-1.2", "libnovers-1.2t64", "libnovers1.2",
                                                         "libnovers1.2t64"]
    assert policy_package_names("pam_unix.so") == []
    assert "libpam0g" in policy_package_names("libpam.so.0")  # the 2005 C++ ABI transition's name, kept
    assert _sonames_of_file("libfoo.so.1.2.3") == ["libfoo.so.1", "libfoo.so.1.2", "libfoo.so.1.2.3"]
    assert _sonames_of_file("dash") == []


def test_rpm_debuglink_parser():
    assert parse_rpm_debuglink("libstdc++.so.6.0.33-14.2.1-3.fc40.x86_64.debug", "libstdc++.so.6.0.33") == \
        ("14.2.1", "3.fc40", "x86_64")
    # file names with '-' and digits: anchored on the basename, or split from the right (RPM forbids '-' in
    # version and release)
    assert parse_rpm_debuglink("x86_64-redhat-linux-gcc-14-14.2.1-3.fc40.x86_64.debug", "x86_64-redhat-linux-gcc-14") \
        == ("14.2.1", "3.fc40", "x86_64")
    assert parse_rpm_debuglink("x86_64-redhat-linux-gcc-14-14.2.1-3.fc40.x86_64.debug", "gcc") == \
        ("14.2.1", "3.fc40", "x86_64")
    assert parse_rpm_debuglink("libpython3.12.so.1.0-3.12.4-1.fc40.aarch64.debug", "libpython3.12.so.1.0") == \
        ("3.12.4", "1.fc40", "aarch64")
    assert parse_rpm_debuglink("perl-5.38.4-508.fc40.x86_64.debug", "perl") == ("5.38.4", "508.fc40", "x86_64")
    assert parse_rpm_debuglink("sudo-1.9.15-1.p5.el9_4.x86_64.debug") == ("1.9.15", "1.p5.el9_4", "x86_64")
    # Debian/Ubuntu build-id names, unknown arches, missing fields
    assert parse_rpm_debuglink("5f1c0a0b7e9d1c2e3f4a5b6c7d8e9f0a1b2c3d.debug", "ls") is None
    assert parse_rpm_debuglink("ls-9.4-6.fc40.sparc.debug", "ls") is None
    assert parse_rpm_debuglink("ls.debug", "ls") is None
    assert parse_rpm_debuglink("ls-9.4.x86_64.debug", "ls") is None
    assert parse_rpm_debuglink(None) is None


def test_debian_upstream_and_names():
    assert debian_upstream("1:3.0.9-1") == "3.0.9"
    assert debian_upstream("2.9.14+dfsg-1.3~deb12u1") == "2.9.14"
    assert debian_upstream("5.2.15-2+b13") == "5.2.15"
    assert debian_upstream("0.5.12") == "0.5.12"  # native
    assert debian_upstream("2.12.7+dfsg+really2.9.14-0.4") == "2.9.14"
    assert related("xz", "xz-utils") and related("procps-ng", "procps") and related("linux-pam", "pam")
    assert related("gcc", "gcc-12") and related("glibc", "glibc") and related("libselinux", "libselinux1")
    assert related("curl", "libcurl3-gnutls") and related("oniguruma", "libonig") and not related("lua", "luajit")
    assert not related("zlib", "openssl") and not related("zlib", "libpng16-16") and not related("ssl", "openssl")


class _N:
    def __init__(self, kind, target=None):
        self.kind, self.link_target = kind, target


class _Root:
    """A fake filesystem root: path -> node, with file contents."""

    def __init__(self, files: dict[str, bytes], links: dict[str, str], dirs: list[str]):
        self.files, self.links = files, links
        self.idx = {p: _N("file") for p in files} | {p: _N("symlink", t) for p, t in links.items()} | \
            {d: _N("dir") for d in dirs}

    def nodes(self):
        return self.idx.items()

    def lget(self, p):
        return self.idx.get(p)

    def read(self, p, limit=None):
        while p in self.links:  # a changelog that is itself a symlink
            p = self.links[p]
        d = self.files.get(p)
        return d[:limit] if d is not None and limit else d


def test_doc_index_symlinked_dirs_and_binnmu():
    root = _Root(files={
        "/usr/share/doc/libfoo1/changelog.Debian.gz": _changelog("foo", "1.2-3"),
        "/usr/share/doc/libfoo1/changelog.Debian.amd64.gz": _changelog("foo", "1.2-3+b2", extra=", binary-only=yes"),
        "/usr/share/doc/bar/changelog.Debian.gz": _changelog("bar", "2:4.5-1"),
        "/usr/share/doc/nativepkg/changelog.gz": _changelog("nativepkg", "7.1", dist="unstable"),
        "/usr/share/doc/upstreamonly/changelog.gz": gzip.compress(b"2024-01-01 Someone\n\t* thing\n"),
    }, links={
        "/usr/share/doc/libfoo-common": "libfoo1",
        "/usr/share/doc/libfoo-dev": "/usr/share/doc/libfoo-common",  # a chain of links
        "/usr/share/doc/outside": "../../lib/elsewhere",
    }, dirs=["/usr/share/doc/libfoo1", "/usr/share/doc/bar", "/usr/share/doc/nativepkg", "/usr/share/doc/upstreamonly"])
    idx = DocIndex(root)
    assert idx.debian and idx.arch == "amd64"
    assert idx.head("libfoo1")[:2] == ("foo", "1.2-3+b2")  # the binNMU changelog is the binary's version
    assert idx.head("libfoo-common")[:2] == ("foo", "1.2-3+b2")
    assert idx.head("libfoo-dev")[:2] == ("foo", "1.2-3+b2")
    assert idx.head("bar")[:3] == ("bar", "2:4.5-1", "/usr/share/doc/bar/changelog.Debian.gz")
    assert idx.head("nativepkg")[:2] == ("nativepkg", "7.1")
    assert idx.head("upstreamonly") is None
    assert idx.head("outside") is None and idx.head("missing") is None


def test_elf_debuglink_fact(tmp_path: Path):
    p = tmp_path / "libx.so.1.0.0"
    p.write_bytes(_elf({".gnu_debuglink": _debuglink("libx.so.1.0.0-1.0.0-7.fc40.x86_64.debug")}))
    assert elf_facts(p)["debuglink"] == "libx.so.1.0.0-1.0.0-7.fc40.x86_64.debug"


class _Comp:
    def __init__(self, name, version=None, **props):
        self.name, self.version, self.properties, self.evidence = name, version, dict(props), []


def _hit(pkg, source, version):
    return ("f", pkg, "how", source, version, f"{source} ({version}) x; urgency=low", f"/usr/share/doc/{pkg}/c.gz")


def test_version_decisions():
    from firmbom.analyze.distro_versions import _apply_debian
    # no version: filled, deb purl of the binary package, upstream release for the CPE
    c = _Comp("audit", **{"firmbom:origin_basis": "unattributed-binaries"})
    assert _apply_debian(c, [_hit("libaudit1", "audit", "1:3.0.9-1")], "debian", "amd64", "r") == "filled"
    assert c.version == "1:3.0.9-1" and c.properties["firmbom:upstream_version"] == "3.0.9"
    assert c.properties["firmbom:purl"] == "pkg:deb/debian/libaudit1@1%3A3.0.9-1?arch=amd64"
    # an agreeing version stays (it may be more precise); the package version is recorded
    c = _Comp("ncurses", "6.4.20221231")
    assert _apply_debian(c, [_hit("libtinfo6", "ncurses", "6.4-4")], "debian", None, "r") == "confirmed"
    assert c.version == "6.4.20221231" and c.properties["firmbom:distro_version"] == "6.4-4"
    assert c.properties["firmbom:purl"] == "pkg:deb/debian/libtinfo6@6.4-4"
    # a disagreeing version is kept and the disagreement recorded ...
    c = _Comp("curl", "7.74.0")
    assert _apply_debian(c, [_hit("libcurl4", "curl", "7.88.1-10")], "debian", None, "r") == "conflict"
    assert c.version == "7.74.0" and "7.88.1-10" in c.properties["firmbom:distro_version_conflict"]
    assert "firmbom:purl" not in c.properties
    # ... unless the component's own symbol versions already contradict it and the changelog satisfies them
    c = _Comp("gcc", "11.4.0", **{"firmbom:version_floor": "12.0.0",
                                   "firmbom:version_conflict": "11.4.0 is older than 12.0.0"})
    assert _apply_debian(c, [_hit("libstdc++6", "gcc-12", "12.3.0-1ubuntu1~22.04")], "ubuntu", "amd64", "r") \
        == "replaced"
    assert c.version == "12.3.0-1ubuntu1~22.04" and c.properties["firmbom:upstream_version"] == "12.3.0"
    assert c.properties["firmbom:superseded_version"].startswith("11.4.0")
    c = _Comp("gcc", "11.4.0", **{"firmbom:version_floor": "13.0.0", "firmbom:version_conflict": "x"})
    assert _apply_debian(c, [_hit("libstdc++6", "gcc-12", "12.3.0-1")], "ubuntu", None, "r") == "conflict"
    # ... or when no file of the component states its version (Ubuntu 22.04 arm64: libgcc_s's GCC_11.0 floor
    # admits the system compiler's 11.4.0, taken from the project's other sightings)
    c = _Comp("gcc", "11.4.0", **{"firmbom:version_floor": "11.0",
                                   "firmbom:version_basis": "inferred-from-sibling-file"})
    assert _apply_debian(c, [_hit("libgcc-s1", "gcc-12", "12.3.0-1ubuntu1~22.04.3")], "ubuntu", "arm64", "r") \
        == "replaced"
    assert c.version == "12.3.0-1ubuntu1~22.04.3" and "other sightings" in c.properties["firmbom:superseded_version"]
    c = _Comp("gcc", "11.4.0", **{"firmbom:version_floor": "13.0",
                                   "firmbom:version_basis": "inferred-from-sibling-file"})
    assert _apply_debian(c, [_hit("libgcc-s1", "gcc-12", "12.3.0-1")], "ubuntu", None, "r") == "conflict"
    # ... or when its own fingerprint candidates hold the changelog's release and not its version
    c = _Comp("libssh2", "1.2.13", **{"firmbom:possible_versions": "1.10.0"})
    assert _apply_debian(c, [_hit("libssh2-1", "libssh2", "1.10.0-3+b1")], "debian", None, "r") == "replaced"
    assert c.version == "1.10.0-3+b1" and "fingerprint candidates" in c.properties["firmbom:superseded_version"]
    # an identified project in another source package's files is not given that package's release
    c = _Comp("zlib")
    assert _apply_debian(c, [_hit("libpng16-16", "libpng1.6", "1.6.39-2")], "debian", None, "r") == "conflict"
    assert c.version is None
    # files of two releases: the component's own project's, else nothing
    c = _Comp("glibc")
    hits = [_hit("libc6", "glibc", "2.36-9"), _hit("libfoo1", "foo", "1.0-1")]
    assert _apply_debian(c, hits, "debian", None, "r") == "filled" and c.version == "2.36-9"
    c = _Comp("grp", **{"firmbom:origin_basis": "unattributed-binaries"})
    assert _apply_debian(c, [_hit("liba1", "a", "1-1"), _hit("libb1", "b", "2-1")], "debian", None, "r") == \
        "ambiguous" and c.version is None
    # binNMUs of one source upload are one release
    c = _Comp("bzip2")
    hits = [_hit("bzip2", "bzip2", "1.0.8-5+b1"), _hit("libbz2-1.0", "bzip2", "1.0.8-5+b1"),
            _hit("bzip2-doc", "bzip2", "1.0.8-5")]
    assert _apply_debian(c, hits, "debian", None, "r") == "filled" and c.version == "1.0.8-5+b1"


# ---- end to end -----------------------------------------------------------------------------------------

def test_debian_scan_versions_from_changelogs(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    lib = "/usr/lib/x86_64-linux-gnu"
    _tar(img, {
        "/etc/os-release": b'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n',
        "/etc/debian_version": b"12.8\n",
        f"{lib}/libqwzx.so.3.1.0": _elf({".text": b"\x90" * 64}),
        "/usr/bin/zorbtool": _elf({".text": b"\x90" * 80}),
        "/usr/share/doc/libqwzx3-common/changelog.Debian.gz": _changelog("qwzx", "1:3.1.0-2"),
        "/usr/share/doc/libqwzx3-common/copyright": b"Format: x\nLicense: MIT\n",
        "/usr/share/doc/zorbtool/changelog.Debian.gz": _changelog("zorb", "0.9-1"),
    }, links={"/usr/share/doc/libqwzx3": "libqwzx3-common"})
    comps = scan(img, tmp_path / "w", isolate=False).components
    by_file = {f.rsplit("/", 1)[-1]: c for c in comps for f in c.files}
    q = by_file["libqwzx.so.3.1.0"]
    assert q.version == "1:3.1.0-2"
    assert q.purl == "pkg:deb/debian/libqwzx3@1%3A3.1.0-2?arch=amd64"
    assert q.properties["firmbom:source_package"] == "qwzx"
    assert any(e.method == "distro-changelog" for e in q.evidence)
    if q.cpe:
        assert ":3.1.0:" in q.cpe
    z = by_file["zorbtool"]
    assert z.version == "0.9-1" and z.purl.startswith("pkg:deb/debian/zorbtool@0.9-1")


def test_debian_perl_xs_module_takes_its_perl_policy_packages_changelog(tmp_path: Path):
    """Debian 13's auto/Text/CharWidth/CharWidth.so is package libtext-charwidth-perl (Perl Policy naming)."""
    img = tmp_path / "rootfs.tar"
    perl = "/usr/lib/x86_64-linux-gnu/perl5/5.40"
    _tar(img, {
        "/etc/os-release": b'ID=debian\nVERSION_ID="13"\nPRETTY_NAME="Debian GNU/Linux 13"\n',
        f"{perl}/auto/Acme/QwzxWidth/QwzxWidth.so": _elf({".text": b"\x90" * 64}),
        f"{perl}/Acme/QwzxWidth.pm": b"package Acme::QwzxWidth;\n1;\n",
        "/usr/share/doc/libacme-qwzxwidth-perl/changelog.Debian.gz": _changelog("libacme-qwzxwidth-perl",
                                                                                "0.04-11+b4", "trixie"),
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    c = next(c for c in comps for f in c.files if f.endswith("/QwzxWidth.so"))
    assert c.version == "0.04-11+b4", (c.name, c.version)
    assert c.purl.startswith("pkg:deb/debian/libacme-qwzxwidth-perl@0.04-11%2Bb4"), c.purl


def test_rpm_scan_versions_from_debuglink(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {
        "/etc/os-release": b'ID=fedora\nVERSION_ID=40\n',
        "/usr/lib64/libqwzx.so.3.1.0": _elf({".gnu_debuglink": _debuglink("libqwzx.so.3.1.0-3.1.0-2.fc40.x86_64.debug")}),
        "/usr/bin/odd-name-2": _elf({".gnu_debuglink": _debuglink("odd-name-2-5.6-1.fc40.x86_64.debug")}),
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    by_file = {f.rsplit("/", 1)[-1]: c for c in comps for f in c.files}
    assert by_file["libqwzx.so.3.1.0"].version == "3.1.0"
    assert by_file["libqwzx.so.3.1.0"].properties["firmbom:distro_release"] == "2.fc40"
    assert by_file["odd-name-2"].version == "5.6"


def test_rpm_debuglink_confirms_a_version_read_from_strings(tmp_path: Path):
    # Fedora's shadow: chage states "4.15.1" beside its name (a weak reading) and its debug link
    # chage-4.15.1-4.fc40.x86_64.debug states the RPM build's: the reading is confirmed, so the component is no lead
    # (the debug link names a file, not a project: a tool named by its own file name stays a lead)
    from firmbom.tiers import LEAD
    img = tmp_path / "rootfs.tar"
    _tar(img, {
        "/etc/os-release": b'ID=fedora\nVERSION_ID=40\n',
        "/usr/bin/chage": _elf({".rodata": b"\x00Usage: chage [options] LOGIN\x00shadow 4.15.1\x00chage 4.15.1\x00"
                                + bytes(64), ".gnu_debuglink": _debuglink("chage-4.15.1-4.fc40.x86_64.debug")}),
        "/usr/bin/zorbix": _elf({".rodata": b"\x00Usage: zorbix [options]\x00zorbix 2.4.1\x00" + bytes(64),
                                 ".gnu_debuglink": _debuglink("zorbix-2.4.1-4.fc40.x86_64.debug")}),
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    by_file = {f.rsplit("/", 1)[-1]: c for c in comps for f in c.files}
    s = by_file["chage"]
    methods = {e.method for e in s.evidence}
    assert (s.name, s.version) == ("shadow", "4.15.1") and "elf:debuglink" in methods, (s.name, s.version, methods)
    assert s.properties.get("firmbom:tier") != LEAD
    z = by_file["zorbix"]
    assert z.properties.get("firmbom:tier") == LEAD or "elf:debuglink" not in {e.method for e in z.evidence}
