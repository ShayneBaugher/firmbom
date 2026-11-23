"""An unversioned twin of an identified project: the files join the project instead."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar
from test_debug_link import _elf_with_altlink
from test_unresolved_needed import elf_needing

PLAIN = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00" + bytes(44)


def _owners(r, suffix: str) -> list[tuple[str, str | None]]:
    return sorted((c.name, c.version) for c in r.components
                  if c.type != "cryptographic-asset" and any(f.endswith(suffix) for f in c.files))


def test_distro_package_files_join_the_program_they_state(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmefree": _elf_with_altlink("acmeprocs", b"\x00acmefree from procps-ng 4.0.4\x00"),
               "/usr/bin/acmewatch": _elf_with_altlink("acmeprocs", b"\x00interval\x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    assert _owners(r, "/acmefree") == [("procps-ng", "4.0.4")], [(c.name, c.version) for c in r.components]
    assert _owners(r, "/acmewatch") == [("procps-ng", "4.0.4")]  # same package: same build
    assert not any(c.name == "acmeprocs" for c in r.components)


def test_a_library_banner_does_not_rename_a_package(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acmetool": _elf_with_altlink("acme-tools", b"\x00deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly \x00")})
    r = scan(img, tmp_path / "w", isolate=False)
    assert ("acme-tools", None) in _owners(r, "/acmetool"), _owners(r, "/acmetool")


def test_a_file_the_signature_names_joins_without_a_package(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/ping": PLAIN + b"\x00bad TOS value: %s\x0020240117\x00iputils\x00ping\x00" + bytes(600)})
    r = scan(img, tmp_path / "w", isolate=False)
    assert _owners(r, "/ping") == [("iputils", "20240117")], [(c.name, c.version) for c in r.components]


def test_user_of_a_library_named_after_one_build_joins_it(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libgallium-25.2.8-0acme1.so": PLAIN + b"\x00Mesa 25.2.8-0acme1\x00" + bytes(600),
               "/usr/lib/libacme_front.so.0": elf_needing("libgallium-25.2.8-0acme1.so", "libc.so.6"),
               "/usr/lib/libacme_other.so.0": elf_needing("libacmedb-5.3.so", "libc.so.6")})
    r = scan(img, tmp_path / "w", isolate=False)
    assert _owners(r, "/libacme_front.so.0") == [("mesa", "25.2.8")], [(c.name, c.version) for c in r.components]
    assert all(n != "mesa" for n, _ in _owners(r, "/libacme_other.so.0"))


def test_member_of_a_project_known_under_a_package_name_takes_its_release(tmp_path: Path):
    """glib identified by file content as the package "libglib2.0-0" : gresource, which glib ships, is another
    package of that build. It keeps its own name and takes the release."""
    from firmbom import known_files
    lib = PLAIN + b"\x00GLib 2.80.0 runtime\x00" + bytes(600)
    learn = tmp_path / "learn.tar"
    _tar(learn, {"/usr/lib/libglib-2.0.so.0": lib, "/etc/acme.conf": b"mode=fast\n" * 40,
                 "/usr/lib/opkg/status": b"Package: libglib2.0-0\nVersion: 2.80.0-r4\nStatus: install user installed\nLicense: MIT\n",
                 "/usr/lib/opkg/info/libglib2.0-0.list": b"/usr/lib/libglib-2.0.so.0\n"})
    db = known_files.build(scan(learn, tmp_path / "w0", isolate=False))
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/lib/libglib-2.0.so.0": lib, "/usr/bin/gresource": PLAIN + b"\x00sections\x00" + bytes(600)})
    r = scan(img, tmp_path / "w", isolate=False, known_files=db)
    assert _owners(r, "/libglib-2.0.so.0") == [("libglib2.0-0", "2.80.0-r4")], [(c.name, c.version) for c in r.components]
    assert _owners(r, "/gresource") == [("gresource", "2.80.0-r4")], _owners(r, "/gresource")
