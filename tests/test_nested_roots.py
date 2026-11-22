"""Systems inside the system: container layers and chroots keep their own package database."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _elf, _tar

LAYER = "/var/lib/docker/overlay2/3f2a9c/diff"


def test_container_layer_package_db(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {
        "/etc/hostname": b"gw\n",
        "/usr/lib/opkg/status": b"Package: hostpkg\nVersion: 1.0-1\nStatus: install ok installed\nArchitecture: arm\n\n",
        "/usr/lib/opkg/info/hostpkg.list": b"/usr/bin/hostpkg\n",
        "/usr/bin/hostpkg": _elf(b"host"),
        # a Debian container layer stored by the image's Docker engine
        LAYER + "/etc/os-release": b'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n',
        LAYER + "/var/lib/dpkg/status": b"Package: bash\nStatus: install ok installed\nVersion: 5.2.15-2+b2\n"
                                        b"Architecture: arm64\nMaintainer: Debian <x@debian.org>\n\n",
        LAYER + "/var/lib/dpkg/info/bash.list": b"/bin\n/bin/bash\n",
        LAYER + "/bin/bash": _elf(b"GNU bash, version 5.2.15"),
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    by = {c.name: c for c in comps}
    assert any(f.endswith("/usr/bin/hostpkg") for f in by["hostpkg"].files)
    bash = by["bash"]
    assert bash.version == "5.2.15-2+b2"
    assert any(f.endswith(LAYER + "/bin/bash") for f in bash.files), bash.files
