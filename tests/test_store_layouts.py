"""Nix/Guix stores, vcpkg's installed database and Conan package folders."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.store_layouts import parse_store_entry
from firmbom.scan import scan

from test_build_paths import _tar

H1 = "0123456789abcdfghijklmnpqrsvwxyz"
H2 = "zyxwvsrqpnmlkjihgfdcba9876543210"


def test_parse_store_entry():
    assert parse_store_entry("openssl-3.0.12") == ("openssl", "3.0.12", None)
    assert parse_store_entry("openssl-3.0.12-bin") == ("openssl", "3.0.12", "bin")
    assert parse_store_entry("util-linux-minimal-2.39.2-lib") == ("util-linux-minimal", "2.39.2", "lib")
    assert parse_store_entry("python3.11-requests-2.31.0") == ("python3.11-requests", "2.31.0", None)
    assert parse_store_entry("etc") == ("etc", None, None)
    assert parse_store_entry("hello-2.12.1.drv") is None
    assert parse_store_entry("source") == ("source", None, None)
    assert parse_store_entry("openssl-3.0.12.tar.gz") is None
    assert parse_store_entry("nixpkgs-src") is None


def test_nix_and_guix_store(tmp_path: Path):
    img = tmp_path / "nixos.tar"
    _tar(img, {
        f"/nix/store/{H1}-openssl-3.0.12/lib/libssl.so.3": b"lib",
        f"/nix/store/{H1}-openssl-3.0.12/lib/libcrypto.so.3": b"lib",
        f"/nix/store/{H2}-curl-8.4.0-bin/bin/curl": b"exe",
        f"/nix/store/{H2}-hello-2.12.1.drv": b"Derive(...)",
        f"/gnu/store/{H1}-zlib-1.3/lib/libz.so.1": b"lib",
        f"/nix/store/{H2}-etc/etc/hostname": b"nixos\n",
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    by = {(c.name, c.version): c for c in comps}
    ssl = by[("openssl", "3.0.12")]
    assert ssl.purl == "pkg:nix/openssl@3.0.12" and len(ssl.files) == 2
    assert ssl.properties["firmbom:store_path"] == f"{H1}-openssl-3.0.12"
    curl = by[("curl", "8.4.0")]
    assert curl.type == "application" and curl.properties["firmbom:store_output"] == "bin"
    assert by[("zlib", "1.3")].purl == "pkg:generic/guix/zlib@1.3"
    assert not any(c.name in ("hello", "etc") for c in comps)


def test_vcpkg_status(tmp_path: Path):
    inst = "/opt/sdk/vcpkg/installed"
    status = (
        "Package: zlib\nVersion: 1.3.1\nPort-Version: 0\nArchitecture: arm64-linux\nMulti-Arch: same\n"
        "Abi: 1234\nDescription: A compression library\nStatus: install ok installed\n\n"
        "Package: curl\nVersion: 8.6.0\nPort-Version: 2\nArchitecture: arm64-linux\nStatus: install ok installed\n\n"
        "Package: curl\nFeature: ssl\nArchitecture: arm64-linux\nStatus: install ok installed\n\n"
        "Package: fmt\nVersion: 10.2.1\nArchitecture: arm64-linux\nStatus: purge ok not-installed\n"
    )
    img = tmp_path / "sdk.tar"
    _tar(img, {
        f"{inst}/vcpkg/status": status.encode(),
        f"{inst}/vcpkg/info/zlib_1.3.1_arm64-linux.list": b"arm64-linux/\narm64-linux/lib/libz.a\narm64-linux/include/zlib.h\n",
        f"{inst}/arm64-linux/lib/libz.a": b"!<arch>\n",
        f"{inst}/arm64-linux/include/zlib.h": b"/* zlib */",
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    by = {(c.name, c.version): c for c in comps}
    z = by[("zlib", "1.3.1")]
    assert z.purl == "pkg:generic/vcpkg/zlib@1.3.1" and len(z.files) == 2
    assert z.properties["firmbom:arch"] == "arm64-linux" and z.description == "A compression library"
    assert by[("curl", "8.6.0")].properties["firmbom:port_version"] == "2"
    assert not any(c.name == "fmt" for c in comps)
    assert sum(1 for c in comps if c.name == "curl") == 1


def test_conan_cache_and_deploy(tmp_path: Path):
    pid = "a" * 40
    img = tmp_path / "conan.tar"
    _tar(img, {
        f"/home/u/.conan/data/zlib/1.2.13/_/_/package/{pid}/lib/libz.a": b"!<arch>\n",
        f"/home/u/.conan/data/poco/1.12.4/acme/stable/package/{pid}/lib/libPocoFoundation.a": b"!<arch>\n",
        "/app/full_deploy/host/fmt/10.1.1/Release/armv8/lib/libfmt.a": b"!<arch>\n",
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    by = {(c.name, c.version): c for c in comps}
    assert by[("zlib", "1.2.13")].purl == "pkg:conan/zlib@1.2.13"
    assert by[("poco", "1.12.4")].properties["firmbom:conan_user"] == "acme"
    assert by[("fmt", "10.1.1")].files
