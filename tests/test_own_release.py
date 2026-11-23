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