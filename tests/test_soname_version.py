"""A library's version from strings that name it next to a version ("libacmewidget" -> "acmewidget 2.4")."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar
from test_unresolved_needed import elf_needing


def _versions(tmp_path: Path, strings: bytes) -> list[str]:
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/lib/libacmewidget.so.2": elf_needing(soname="libacmewidget.so.2") + strings})
    r = scan(img, tmp_path / "w", isolate=False)
    return sorted(c.version or "" for c in r.components if c.name == "acmewidget")


def test_release_string(tmp_path: Path):
    assert _versions(tmp_path, b"\x00acmewidget 2.4.1 ready\x00") == ["2.4.1"]


def test_interface_paths_are_not_releases(tmp_path: Path):
    strings = (b"\x00hardware/interfaces/acmewidget/1.0/IWidget.hal\x00vendor.acme.acmewidget/1.1\x00"
               b"android.hardware.acmewidget@1.2::IWidget\x00")
    assert _versions(tmp_path, strings) == []


def test_many_versions_are_an_api_list(tmp_path: Path):
    strings = b"\x00acmewidget 1.0\x00acmewidget 1.1\x00acmewidget 1.2\x00"
    assert _versions(tmp_path, strings) == []


def test_api_protocol_and_spec_series_are_not_releases(tmp_path: Path):
    assert _versions(tmp_path, b"\x00ACMEWIDGET 3.0\x00") == []  # "ODBC 3.0"
    assert _versions(tmp_path, b"\x00AcmeWidget/1.0\x00") == []  # "UPnP/1.0"
    assert _versions(tmp_path, b"\x00ACMEWIDGET-2.1\x00") == []  # "EXIF-2.1"
    assert _versions(tmp_path, b"\x00acmewidget/2.15\x00") == ["2.15"]


def test_a_project_the_signatures_know_is_left_to_them(tmp_path: Path):
    """PHP's openssl.so extension carries the linked OpenSSL's banner; the signature scan judges it."""
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/lib/php8/openssl.so": elf_needing("libssl.so.3", soname="openssl.so") + b"\x00OpenSSL 3.0.16\x00"})
    r = scan(img, tmp_path / "w", isolate=False)
    assert not [c for c in r.components if c.name == "openssl" and c.version], [(c.name, c.version) for c in r.components]


def test_a_dot_zero_series_beside_another_number_is_an_api_list(tmp_path: Path):
    """"Vulkan 1.0" and "Vulkan 1.1": the API versions spoken, even though "1.0" alone reads as a series."""
    assert _versions(tmp_path, b"\x00acmewidget 1.0\x00acmewidget 1.1\x00") == []


def test_a_known_projects_own_library_states_its_release(tmp_path: Path):
    """libcups.so.2 holding "CUPS/2.4.7" states CUPS's release; only a plugin module named after a project
    (openssl.so) is left to the signature scan."""
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/lib/libcups.so.2": elf_needing("libc.so.6", soname="libcups.so.2") + b"\x00CUPS/2.4.7\x00"})
    r = scan(img, tmp_path / "w", isolate=False)
    assert [(c.name, c.version) for c in r.components if c.name == "cups"] == [("cups", "2.4.7")], \
        [(c.name, c.version) for c in r.components]
def test_apr_major_in_name_release():
    from firmbom.compose.compose import _major_in_name_release as r
    assert r("libaprutil-1.so.0.6.1") == "1.6.1"
    assert r("libapr-1.so.0.7.4") == "1.7.4"
    assert r("libacme-1.so.0.6.1") is None  # not an APR-scheme project
    assert r("libapr-1.so.0") is None


def test_compatibility_prose_is_not_the_release(tmp_path: Path):
    """"relative to the startup directory since acmewidget 2.12.0_rc2" names an older release."""
    assert _versions(tmp_path, b"\x00NOTE: paths are relative since acmewidget 2.12.0_rc2\x00") == []


def test_one_soname_in_directories_of_two_releases_is_two_builds(tmp_path: Path):
    """php8.2/modules/intl.so and php8.4/modules/intl.so share their soname: directories named for two releases
    hold two builds, not one component."""
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/lib/acmephp8.2/modules/acmeintl.so": elf_needing(soname="acmeintl.so") + b"\x00one\x00",
               "/usr/lib/acmephp8.4/modules/acmeintl.so": elf_needing(soname="acmeintl.so") + b"\x00two\x00"})
    r = scan(img, tmp_path / "w", isolate=False)
    owners = {f.split("/")[-3]: id(c) for c in r.components for f in c.files}
    assert owners["acmephp8.2"] != owners["acmephp8.4"], owners


def test_qt_version_among_a_qt_programs_about_literals_is_qts(tmp_path: Path):
    """smtube stores QT_VERSION_STR "5.15.7" beside its about box's "Version: %1" and prints "Compiled with Qt %1
    (using %2)": a release of the linked Qt's major is Qt's, not the program's."""
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/bin/acmetube": elf_needing("libQt5Core.so.5", "libQt5Gui.so.5")
               + b"\x00http://www.acmetube.org\x005.15.7\x00Version: %1\x00<p><b>\x00"
               b"Compiled with Qt %1 (using %2)\x00"})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got.get("acmetube") != "5.15.7", got

def test_c_api_library_named_for_a_bundled_crate_is_its_own(tmp_path: Path):
    """librustls.so.0.15.7 (rustls-ffi) compiles in the rustls 0.23.46 crate from the Cargo registry: the library
    is the binding project's own, listed by its name, and the crate a dependency inside it."""
    img = tmp_path / "img.tar"
    reg = b"/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/"
    _tar(img, {"/usr/lib/libacmetls.so.0.15.7": elf_needing("libc.so.6", soname="libacmetls.so.0") + b"\x00" + reg + b"acmetls-0.23.46/src/conn.rs\x00"
               + reg + b"untrusted-0.9.0/src/lib.rs\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    vers = {(c.name, c.version) for c in r.components if any(f.endswith("libacmetls.so.0.15.7") for f in c.files)}
    assert ("acmetls", "0.23.46") in vers and any(n == "libacmetls" for n, _ in vers), vers

def test_python_module_named_for_a_registry_crate_is_the_binding(tmp_path: Path):
    """comrak.abi3.so (python-comrak 0.0.16) wraps the comrak 0.54.0 crate built from the Cargo registry: the
    module is the Python binding, whose release the crate's registry source path does not state."""
    img = tmp_path / "img.tar"
    reg = b"/build/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/"
    mod = "/usr/lib/python3.12/site-packages/acmemark/acmemark.abi3.so"
    _tar(img, {mod: elf_needing("libc.so.6") + b"\x00" + reg + b"acmemark-0.54.0/src/parser/autolink.rs\x00"
               + reg + b"pyo3-0.29.0/src/err/mod.rs\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    vers = {(c.name, c.version, "cargo" if (c.purl or "").startswith("pkg:cargo/") else "") for c in r.components if mod.lstrip("/") in " ".join(c.files)}
    assert ("acmemark", "0.54.0", "cargo") in vers, vers
    assert not any(v == "0.54.0" for n, v, p in vers if p != "cargo"), vers
    assert any(n == "acmemark" and p != "cargo" for n, v, p in vers), vers

def test_xbps_build_directory_states_the_release(tmp_path: Path):
    """Void's xbps-src unpacks the release tarball at /builddir/<name>-<release>/, in upstream's spelling
    ("/builddir/AcmePlayer-3.6.8", ending a string, and its build directory below it)."""
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/AcmePlayer": elf_needing("libc.so.6") + b"\x00 failed\x00/builddir/AcmePlayer-3.6.8\x00"
               b"/builddir/AcmePlayer-3.6.8/_build/x\x00" + bytes(400)})
    r = scan(img, tmp_path / "w", isolate=False)
    got = {f.rsplit("/", 1)[-1]: c.version for c in r.components for f in c.files}
    assert got.get("AcmePlayer") == "3.6.8", got