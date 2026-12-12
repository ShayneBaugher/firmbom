"""QNX images: what boot images carry outside their files (the partition boot loader, the IFS startup program), and
third-party ports that the platform's build system stamped (TAGID) belonging to their own projects. Fixtures are
synthetic; board and product names are invented."""

from __future__ import annotations

from test_compose_e2e import _qnx_elf, _scan, _tar
from test_qnx_erofs import IFS_ITEMS, QNX6_ITEMS, ifs_image, qnx6_image

NET = {"NAME": "x", "VERSION": "1935", "TAGID": "PSP_networking_br700"}
CORE = {"NAME": "libc.so", "DESCRIPTION": "C library", "VERSION": "6.5.0", "TAGID": "650SP1-166"}


def _net(name: str, extra: bytes = b"") -> bytes:
    return _qnx_elf({**NET, "NAME": name}) + extra


def test_ports_inside_the_networking_line_are_their_own_projects(tmp_path):
    """dhclient states its release bare ("4.1-ESV-R3"): the DHCP suite's other programs (omshell) join it; pf's
    control program names pf by its ioctls; a second soname of an identified library is that project at an
    unknown release, not the platform's."""
    files = {
        "/proc/boot/libc.so.3": _qnx_elf(CORE),
        "/sbin/io-pkt-v4": _net("io-pkt-v4"),
        "/usr/sbin/dhclient": _net("dhclient", b"\x004.1-ESV-R3\x00"),
        "/usr/sbin/omshell": _net("omshell"),
        "/sbin/pfctl": _net("pfctl", b"\x00DIOCGETRULESETS\x00"),
        # (the database line's only file: no qnx-qdb component is left)
        "/usr/lib/libexpat.so.7": _qnx_elf({"NAME": "libexpat.so", "VERSION": "1", "TAGID": "PSP_qdb_br700"})
        + b"\x00expat_2.1.0\x00",
        "/usr/lib/libexpat.so.2": _qnx_elf({**CORE, "NAME": "libexpat.so"}),
    }
    img = tmp_path / "qnx.tar"
    _tar(img, files)
    res = _scan(tmp_path, img)
    by: dict[tuple[str, str | None], object] = {(c.name, c.version): c for c in res.components}
    base = {c.name: sorted(f.rsplit("/", 1)[-1] for f in c.files) for c in res.components}
    dhcp = by[("isc-dhcp", "4.1-ESV-R3")]
    assert base["isc-dhcp"] == ["dhclient", "omshell"]
    assert dhcp.properties["firmbom:built_by"] == "qnx-io-pkt"
    assert base["openbsd-pf"] == ["pfctl"]
    assert base["qnx-io-pkt"] == ["io-pkt-v4"]
    assert sorted(f.rsplit("/", 1)[-1] for f in by[("expat", "2.1.0")].files) == ["libexpat.so.7"]
    old = by[("expat", None)]
    assert [f.rsplit("/", 1)[-1] for f in old.files] == ["libexpat.so.2"]
    assert old.properties["firmbom:built_by"] == "qnx-neutrino"
    assert base["qnx-neutrino"] == ["libc.so.3"]
    assert by[("expat", "2.1.0")].properties["firmbom:built_by"] == "qnx-qdb" and "qnx-qdb" not in base


def test_library_family_joins_the_release_its_soname_states(tmp_path):
    """ICU's libraries carry its release major in their soname: libicui18n.so.61 (no ICU text of its own) is ICU
    61's, beside the data library that states icudt61l; a GPU profiling server states its release as X.Y@build."""
    files = {
        "/proc/boot/libc.so.3": _qnx_elf(CORE),
        "/usr/lib/libicudata.so.61": _qnx_elf({**CORE, "NAME": "libicudata.so"}) + b"\x00icudt61l\x00",
        "/usr/lib/libicui18n.so.61": _qnx_elf({**CORE, "NAME": "libicui18n.so"}),
        "/usr/bin/PVRPerfServer": _qnx_elf({**CORE, "NAME": "PVRPerfServer"}) + b"\x004.2@1234567\x00",
    }
    img = tmp_path / "qnx.tar"
    _tar(img, files)
    res = _scan(tmp_path, img)
    by = {c.name: c for c in res.components}
    icu = by["icu"]
    assert icu.version == "61" and sorted(f.rsplit("/", 1)[-1] for f in icu.files) == [
        "libicudata.so.61", "libicui18n.so.61"]
    assert icu.properties["firmbom:built_by"] == "qnx-neutrino"
    assert by["powervr-perfserver"].version == "4.2@1234567"
    assert [f.rsplit("/", 1)[-1] for f in by["qnx-neutrino"].files] == ["libc.so.3"]


def test_soname_names_the_release_line_of_a_versionless_library():
    from firmbom.compose.compose import _soname_release_line
    from firmbom.model import Candidate
    lst = [Candidate(name="icu", version="58", files=["/usr/lib/libacmeicudata.so.58"]),
           Candidate(name="icu", version="49", files=["/usr/lib/libacmeicudata.so.49"])]
    assert _soname_release_line(["/usr/lib/libacmeicuuc.so.49"], lst) == "49"
    assert _soname_release_line(["/usr/lib/libacmeicuuc.so.58.2"], lst) == "58"
    # the family is here on other lines only: not 58
    assert _soname_release_line(["/usr/lib/libacmeicuuc.so.50"], lst[:1]) is False
    # an unrelated library, or a project whose soname is not its release, says nothing
    assert _soname_release_line(["/usr/lib/libother.so.58"], lst) is None
    gnu = [Candidate(name="gnutls", version="3.6.16", files=["/usr/lib/libgnutls.so.30"])]
    assert _soname_release_line(["/usr/lib/libgnutlsxx.so.28"], gnu) is None


def test_qnx6_boot_loader_is_a_component(tmp_path):
    raw = bytearray(qnx6_image(QNX6_ITEMS))
    text = b"QNX v1.2b Boot Loader"
    raw[0x200:0x200 + len(text)] = text
    img = tmp_path / "acme-apps.img"
    img.write_bytes(bytes(raw))
    res = _scan(tmp_path, img)
    loader = next(c for c in res.components if c.name == "qnx-boot-loader")
    assert loader.version == "1.2b" and loader.type == "firmware" and loader.supplier == "BlackBerry QNX"


def _startup_ifs(code: bytes) -> bytes:
    raw = bytearray(ifs_image(IFS_ITEMS, startup=True))
    assert len(code) <= 448
    raw[64:64 + len(code)] = code  # the startup code area after the 64-byte startup header
    return bytes(raw)


def test_ifs_startup_named_by_its_program_and_bsp_path(tmp_path):
    code = b"\x00startup-acmeboard\x00/src/hardware/startup/boards/acmesoc/acmeboard/main.c\x00"
    img = tmp_path / "acme.ifs"
    img.write_bytes(_startup_ifs(code))
    res = _scan(tmp_path, img)
    st = next(c for c in res.components if c.name.startswith("startup-"))
    assert st.name == "startup-acmeboard" and st.type == "firmware"
    assert st.properties["firmbom:bsp_soc"] == "acmesoc" and st.properties["firmbom:bsp_board"] == "acmeboard"
    assert [f.rsplit("/", 1)[-1] for f in st.files] == ["startup.bin"]


def test_ifs_startup_stub_without_identity_is_no_component(tmp_path):
    img = tmp_path / "nested.ifs"
    img.write_bytes(_startup_ifs(b""))
    res = _scan(tmp_path, img)
    assert not [c for c in res.components if "startup" in c.name]
