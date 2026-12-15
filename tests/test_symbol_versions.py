"""Release floors from ELF version nodes, and the version-conflict check they enable."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.symbol_versions import floors, vkey
from firmbom.compose.compose import _older
from firmbom.scan import scan

from test_build_paths import _tar

LIB = (Path(__file__).parent / "fixtures" / "binfmt" / "libzver.so.1").read_bytes()


def test_floors_from_version_nodes():
    f = floors(["libc.so.6", "GLIBC_2.2.5", "GLIBC_2.34", "GLIBC_2.38", "GLIBC_PRIVATE"])
    assert f == {"glibc": ("2.38", "GLIBC_2.38")}
    assert floors(["libcrypto.so.1.1", "OPENSSL_1_1_0", "OPENSSL_1_1_1", "OPENSSL_1_1_1d"])["openssl"][0] == "1.1.1d"
    assert floors(["libmount.so.1", "MOUNT_2.19", "LIBMOUNT_2.39"])["util_linux"][0] == "2.39"
    assert floors(["libjpeg.so.8", "LIBJPEG_8.0"]) == {}  # ABI names are not releases
    # other projects reuse node names: only the project's own libraries count
    assert floors(["GLIBC_2.0", "GCC_3.0"], ("libgcc_s.so.1",)) == {"gcc": ("3.0", "GCC_3.0")}
    assert floors(["LIBXML2_1.1.34"], ("libxslt.so.1", "libxslt.so.1.1.43")) == {}
    assert floors(["GLIBC_2.17"], ("ld-linux-aarch64.so.1",))["glibc"][0] == "2.17"
    assert floors(["GLIBC_2.17"], ("", "libnss_files.so.2"))["glibc"][0] == "2.17"
    # libxcrypt's libcrypt.so.1 keeps glibc-compatible GLIBC_2.2.5 beside its own XCRYPT_ nodes: not glibc
    assert floors(["libcrypt.so.1", "XCRYPT_2.0", "XCRYPT_4.3", "GLIBC_2.2.5"], ("libcrypt.so.1",
                                                                                 "libcrypt.so.1.1.0")) == {}
    assert floors(["libcrypt.so.1", "GLIBC_2.2.5"], ("libcrypt.so.1",))["glibc"][0] == "2.2.5"  # glibc's own


def test_libudev_nodes_eudev_shares_do_not_name_systemd():
    """FRITZ!Box/UniFi: eudev 3.2.11's libudev.so.1.6.3 defines LIBUDEV_183..LIBUDEV_215 like systemd's; only a
    later node (systemd 247's) is systemd's own."""
    eudev = ["libudev.so.1", "LIBUDEV_183", "LIBUDEV_189", "LIBUDEV_196", "LIBUDEV_199", "LIBUDEV_215"]
    assert floors(eudev, ("libudev.so.1", "libudev.so.1.6.3")) == {}
    sd = floors([*eudev, "LIBUDEV_247", "LIBUDEV_251"], ("libudev.so.1", "libudev.so.1.7.5"))
    assert sd == {"systemd": ("251", "LIBUDEV_251")}
    assert floors(["libsystemd.so.0", "LIBSYSTEMD_209", "LIBSYSTEMD_255"], ("libsystemd.so.0",))["systemd"][0] == "255"


def test_version_keys_and_comparison():
    assert vkey("1:1.2.13.dfsg-1") == (1, 2, 13)
    assert vkey("1_1_1d") == (1, 1, 1, "d")
    assert _older(vkey("1.2.11"), vkey("1.2.12"))
    assert not _older(vkey("1.2"), vkey("1.2.12"))  # abbreviated, not older
    assert not _older(vkey("1.1.1k"), vkey("1.1.1d"))
    assert not _older(vkey("3.0.13"), vkey("3.0.0"))


def test_floor_lands_on_the_owning_package_and_flags_a_conflict(tmp_path: Path):
    img = tmp_path / "r.tar"
    _tar(img, {
        "/etc/os-release": b"ID=debian\nVERSION_ID=12\n",
        "/var/lib/dpkg/status": (b"Package: zlib1g\nStatus: install ok installed\nVersion: 1:1.2.11.dfsg-1\n"
                                 b"Source: zlib\nMaintainer: Debian <debian-devel@lists.debian.org>\n"),
        "/var/lib/dpkg/info/zlib1g.list": b"/usr/lib/libz.so.1\n",
        "/usr/lib/libz.so.1": LIB,
        "/opt/other/libz.so.1": LIB + b"\0",  # an unowned copy: the version nodes name the library
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    pkg = next(c for c in comps if c.name == "zlib1g")
    assert pkg.properties.get("firmbom:version_floor") == "1.2.12"
    assert "older than 1.2.12" in pkg.properties.get("firmbom:version_conflict", "")
    other = [c for c in comps if c.name == "zlib" and any("/opt/other/" in f for f in c.files)]
    assert other and other[0].properties.get("firmbom:version_floor") == "1.2.12"


def test_exact_release_nodes():
    from firmbom.analyze.detectors.symbol_versions import exact_releases
    assert exact_releases(["SAMBA_4.22.11_PRIVATE_SAMBA", "TEVENT_0.15.0"]) == {
        "samba": ("4.22.11", "SAMBA_4.22.11_PRIVATE_SAMBA")}
    vendor = "SAMBA_4.22.11_ACMEOS_4.22.11_7_PRIVATE_SAMBA"
    assert exact_releases([vendor]) == {"samba": ("4.22.11", vendor)}
    assert exact_releases(["SAMBA_ERRORS_1.0.0", "SAMBA_4.22.11"]) == {}  # public ABI node; no private marker
    assert exact_releases(["SAMBA_4.22.11_PRIVATE_SAMBA", "SAMBA_4.21.0_PRIVATE_SAMBA"]) == {}
