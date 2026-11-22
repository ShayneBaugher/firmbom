"""pacman local database."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar

DESC = b"""%NAME%
openssl

%VERSION%
3.3.2-1

%BASE%
openssl

%ARCH%
aarch64

%PACKAGER%
Arch Linux ARM Build System <builder+seattle@archlinuxarm.org>

%LICENSE%
Apache-2.0

"""
FILES = b"%FILES%\nusr/\nusr/bin/\nusr/bin/openssl\nusr/lib/libssl.so.3\n\n"


def test_pacman_local_db(tmp_path: Path):
    img = tmp_path / "alarm.tar"
    _tar(img, {
        "/etc/os-release": b'ID=archarm\nNAME="Arch Linux ARM"\n',
        "/usr/bin/openssl": b"#!x\n",
        "/usr/lib/libssl.so.3": b"lib",
        "/var/lib/pacman/local/ALPM_DB_VERSION": b"9\n",
        "/var/lib/pacman/local/openssl-3.3.2-1/desc": DESC,
        "/var/lib/pacman/local/openssl-3.3.2-1/files": FILES,
    })
    c = next(c for c in scan(img, tmp_path / "w", isolate=False).components if c.name == "openssl")
    assert c.version == "3.3.2-1"
    assert c.purl.startswith("pkg:alpm/archarm/openssl@3.3.2-1")
    assert c.licenses == ["Apache-2.0"]
    assert sorted(f.rsplit("/", 1)[-1] for f in c.files) == ["libssl.so.3", "openssl"]
