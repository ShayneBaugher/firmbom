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
