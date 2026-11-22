"""A manifest record names the versioned package, not unversioned static copies of the same project."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar


def _image(tmp_path: Path) -> Path:
    status = (b"Package: libz1\nVersion: 1.3.1-r0\nSource: zlib_1.3.1.bb\nStatus: install ok installed\n"
              b"Architecture: cortexa7\n\n")
    manifest = b"PACKAGE NAME: zlib\nPACKAGE VERSION: 1.3.1\nRECIPE NAME: zlib\nLICENSE: Zlib\n\n"
    zlib_static = (b"\x00" * 64 + b"incorrect header check\x00invalid block type\x00invalid distance too far back\x00"
                   b"invalid stored block lengths\x00too many length or distance symbols\x00" + b"\x00" * 64)
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/var/lib/opkg/status": status,
               "/usr/lib/opkg/info/libz1.list": b"/usr/lib/libz.so.1.3.1\n",
               "/usr/lib/libz.so.1.3.1": b"\x7fELF" + bytes(60) + b"deflate 1.3.1 Copyright 1995-2024 Jean-loup "
                                                                b"Gailly and Mark Adler\x00" + bytes(64),
               "/usr/share/common-licenses/license.manifest": manifest,
               "/boot/u-boot.bin": zlib_static,
               # a second zlib release elsewhere keeps the static copy's version unknown
               "/opt/legacy/libzold.so": b"\x7fELF" + bytes(60) + b"deflate 1.2.8 Copyright 1995-2013 Jean-loup "
                                                                b"Gailly and Mark Adler\x00" + bytes(64)})
    return img


def test_manifest_record_goes_to_versioned_package(tmp_path: Path):
    r = scan(_image(tmp_path), tmp_path / "w", isolate=False)
    declared = [c for c in r.components if "firmbom:declared_in" in c.properties]
    assert declared and all(c.version for c in declared), [(c.name, c.version) for c in declared]
