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
