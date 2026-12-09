"""A project library whose real name keeps its minor line's first release joins the identified build."""

from __future__ import annotations

from pathlib import Path

from firmbom.compose.compose import _same_line_not_newer
from firmbom.scan import scan

from test_build_paths import _tar

ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00" + bytes(44)


def test_same_line_not_newer():
    assert _same_line_not_newer("2.14.0", "2.14.4")
    assert _same_line_not_newer("2.14.4", "2.14.4-r1")
    assert not _same_line_not_newer("2.14.5", "2.14.4")
    assert not _same_line_not_newer("2.15.0", "2.14.4")
    assert not _same_line_not_newer("5.0.0", "5.15.10")
    assert not _same_line_not_newer("2.14.0", None)


def _owners(tmp_path: Path, files: dict[str, bytes]) -> dict[str, tuple[str, str | None]]:
    img = tmp_path / "img.tar"
    _tar(img, files)
    r = scan(img, tmp_path / "w", isolate=False)
    return {f.rsplit("/", 1)[-1]: (c.name, c.version) for c in r.components for f in c.files}


def test_library_of_the_minor_line_joins_the_identified_build(tmp_path: Path):
    """apk-tools 2.14.4 ships libapk.so.2.14.0."""
    got = _owners(tmp_path, {
        "/sbin/apk": ELF + b"\x00apk-tools 2.14.4, compiled for x86_64.\x00" + bytes(400),
        "/lib/libapk.so.2.14.0": ELF + b"\x00apk_db_init\x00" + bytes(400)})
    assert got["libapk.so.2.14.0"] == ("apk-tools", "2.14.4"), got


def test_library_past_the_build_does_not_join(tmp_path: Path):
    got = _owners(tmp_path, {
        "/sbin/apk": ELF + b"\x00apk-tools 2.14.4, compiled for x86_64.\x00" + bytes(400),
        "/lib/libapk.so.2.14.9": ELF + b"\x00apk_db_init\x00" + bytes(400)})
    assert got["libapk.so.2.14.9"] != ("apk-tools", "2.14.4"), got
