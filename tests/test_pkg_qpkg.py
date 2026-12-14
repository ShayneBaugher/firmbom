"""QNAP QPKG installed-app registry (/etc/config/qpkg.conf)."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.pkg_qpkg import _install_path, parse_ini
from firmbom.scan import scan

from test_build_paths import _tar

# Two [section] blocks from a QTS NAS, as quoted in a Plex forum thread (see examples/SOURCES.txt).
PLEX_CONF = (
    b"[PlexMediaServer]\n"
    b"Name = PlexMediaServer\n"
    b"Version = 1.40.5\n"
    b"Author = Plex Build Team\n"
    b"Shell = /share/ZFS530_DATA/.qpkg/PlexMediaServer/plex.sh\n"
    b"Install_Path = /share/ZFS530_DATA/.qpkg/PlexMediaServer\n"
    b"Enable = TRUE\n"
    b"\n"
    b"[NvKernelDriver]\n"
    b"Version = 5.2.0.2860\n"
    b"Install_Path = /share/ZFS530_DATA/.qpkg/NvKernelDriver\n"
    b"Enable = TRUE\n"
    b"Status = complete\n"
)

# One [Entware] section, as quoted in a public gist (see examples/SOURCES.txt).
ENTWARE_CONF = (
    b"[Entware]\n"
    b"Name = Entware\n"
    b"Class = null\n"
    b"Status = complete\n"
    b"Display_Name = Entware-std\n"
    b"Version = 1.02\n"
    b"Author = zyxmon\n"
    b"Install_Path = /share/CACHEDEV1_DATA/.qpkg/Entware\n"
    b"RC_Number = 101\n"
    b"Enable = TRUE\n"
)

# QDK build-time qpkg.cfg, as shipped in the frpc-qnap project (examples/SOURCES.txt).
FRPC_CFG = (
    b'# Name of the packaged application.\n'
    b'QPKG_NAME="frpc"\n'
    b'QPKG_DISPLAY_NAME="Frp Client"\n'
    b'QPKG_VER="0.42.0"\n'
    b'QPKG_AUTHOR="timzhong"\n'
    b'#QPKG_LICENSE=""\n'
    b'QTS_MINI_VERSION="4.1.0"\n'
)


def _components(tmp_path: Path, conf: bytes, extra: dict[str, bytes] | None = None):
    img = tmp_path / "qnap.tar"
    files = {"/etc/config/qpkg.conf": conf, "/etc/os-release": b"ID=qts\n"}
    files.update(extra or {})
    _tar(img, files)
    return scan(img, tmp_path / "w", isolate=False).components


def test_parse_ini_real_text():
    secs = parse_ini(PLEX_CONF.decode())
    assert [s for s, _ in secs] == ["PlexMediaServer", "NvKernelDriver"]
    assert secs[0][1]["Version"] == "1.40.5" and secs[0][1]["Author"] == "Plex Build Team"
    assert secs[0][1]["Install_Path"] == "/share/ZFS530_DATA/.qpkg/PlexMediaServer"
    assert "Name" not in secs[1][1] and secs[1][1]["Status"] == "complete"
    ent = parse_ini(ENTWARE_CONF.decode())[0][1]
    assert ent["Display_Name"] == "Entware-std" and ent["RC_Number"] == "101" and ent["Enable"] == "TRUE"


def test_parse_ini_rules():
    text = "# comment\n[A]\nk = \"quoted\"\nk = second\n; x\n[B\nbroken line\n[C]\nv = " + "9" * 5000 + "\n"
    secs = dict(parse_ini(text))
    assert secs["A"] == {"k": "quoted"}           # first occurrence wins, quotes stripped
    assert "[B" not in secs and "B" not in secs    # unterminated header is not a section
    assert secs["C"] == {}                         # over-long value dropped


def test_install_path_rules():
    assert _install_path("/share/CACHEDEV1_DATA/.qpkg/Entware") == "/share/CACHEDEV1_DATA/.qpkg/Entware"
    assert _install_path("/share/X/../../etc") is None
    assert _install_path("/") is None
    assert _install_path("relative/path") is None
    assert _install_path("") is None


def test_qpkg_end_to_end(tmp_path: Path):
    d = "/share/ZFS530_DATA/.qpkg/PlexMediaServer"
    comps = _components(tmp_path, PLEX_CONF, {
        f"{d}/plex.sh": b"#!/bin/sh\n",
        f"{d}/lib/libplex.so": b"lib",
        f"{d}/qpkg.cfg": b'QPKG_LICENSE="Plex EULA"\n',
    })
    c = next(c for c in comps if c.name == "PlexMediaServer")
    assert c.version == "1.40.5"
    assert c.purl == "pkg:generic/PlexMediaServer@1.40.5"
    assert c.supplier == "Plex Build Team"
    assert c.licenses == ["Plex EULA"]
    assert c.properties["firmbom:qpkg_enabled"] == "TRUE"
    assert any(f.endswith(f"{d}/plex.sh") for f in c.files)
    assert any(f.endswith(f"{d}/lib/libplex.so") for f in c.files)
    assert c.evidence[0].method == "package-db:qpkg"


def test_qpkg_cfg_fallback_fills_missing_version(tmp_path: Path):
    d = "/share/CACHEDEV1_DATA/.qpkg/frpc"
    conf = b"[frpc]\nInstall_Path = " + d.encode() + b"\nEnable = TRUE\n"
    c = next(c for c in _components(tmp_path, conf, {f"{d}/qpkg.cfg": FRPC_CFG, f"{d}/frpc.sh": b"x"})
             if c.name == "frpc")
    assert c.version == "0.42.0" and c.supplier == "timzhong" and c.purl == "pkg:generic/frpc@0.42.0"


def test_entware_record(tmp_path: Path):
    comps = _components(tmp_path, ENTWARE_CONF)
    c = next(c for c in comps if c.name == "Entware")
    assert c.version == "1.02" and c.supplier == "zyxmon"
    assert c.purl == "pkg:generic/Entware@1.02"
    assert c.properties["firmbom:display_name"] == "Entware-std"
    assert c.files == []  # Install_Path absent from the image: nothing to own


def test_empty_conf_yields_nothing(tmp_path: Path):
    assert not [c for c in _components(tmp_path, b"") if c.evidence and c.evidence[0].method == "package-db:qpkg"]


def test_truncated_conf_no_exception(tmp_path: Path):
    comps = _components(tmp_path, PLEX_CONF[:60])  # cut inside the first section's Version line
    assert all(c.name for c in comps)
    assert not [c for c in comps if c.name == "NvKernelDriver"]


def test_garbage_bytes_yield_nothing(tmp_path: Path):
    comps = _components(tmp_path, b"\x89PNG\r\n\x1a\n\x00\x00\xff\xfe[\x00x\x00]\x00\n")
    assert not [c for c in comps if c.evidence and c.evidence[0].method == "package-db:qpkg"]


def test_utf16_encoding_yields_nothing(tmp_path: Path):
    comps = _components(tmp_path, PLEX_CONF.decode().encode("utf-16-le"))
    assert not [c for c in comps if c.evidence and c.evidence[0].method == "package-db:qpkg"]


def test_huge_fields_no_bogus_component(tmp_path: Path):
    conf = (b"[PlexMediaServer]\nName = " + b"A" * 100 + b"\nVersion = " + b"9" * 5000 +
            b"\nInstall_Path = /share/X/.qpkg/Y\n")
    c = next(c for c in _components(tmp_path, conf) if c.name == "PlexMediaServer")  # Name too long: section used
    assert c.version is None  # over-long version dropped, not reported


def test_bad_version_and_name_rejected(tmp_path: Path):
    conf = b"[Odd]\nVersion = 1.0 ; rm -rf /\n"
    assert not [c for c in _components(tmp_path, conf) if c.name == "Odd" and c.version]
