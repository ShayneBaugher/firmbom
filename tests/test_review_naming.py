"""Naming: pppd and the plugins it loads from /usr/lib/pppd/<release>/ are the ppp project (CPE samba:ppp /
point-to-point_protocol), whatever the plugin's file name (ppp 2.4.x ships its PPPoE plugin as rp-pppoe.so). pppd
states its release in its plugin directory path. The files are invented and built at run time."""

from __future__ import annotations

import io
import struct
import tarfile
from pathlib import Path

from firmbom.analyze.rules.index import get_database
from firmbom.scan import scan


def _tar(path: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))


def _elf(rodata: bytes, etype: int = 2) -> bytes:
    """A little-endian ELF32 (ARM) with a .rodata section."""
    shstr = b"\0.shstrtab\0.rodata\0"
    body = shstr + rodata
    body += b"\0" * ((-(52 + len(body))) % 4)
    shoff = 52 + len(body)
    shdrs = struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    shdrs += struct.pack("<IIIIIIIIII", 1, 3, 0, 0, 52, len(shstr), 0, 0, 1, 0)
    shdrs += struct.pack("<IIIIIIIIII", 11, 1, 2, 0, 52 + len(shstr), len(rodata), 0, 0, 1, 0)
    ehdr = (b"\x7fELF\x01\x01\x01" + bytes(9)
            + struct.pack("<HHIIIIIHHHHHH", etype, 40, 1, 0, 0, shoff, 0, 52, 0, 0, 40, 3, 1))
    return ehdr + body + shdrs


def _strings(*xs: str) -> bytes:
    return b"\0" + b"\0".join(x.encode() for x in xs) + b"\0"


PPPD = _elf(_strings("pppd %s started by %s, uid %d", "pppd version %s", "/usr/lib/pppd/2.4.7",
                     "Plugin %s is for pppd version %s, this is %s", "/etc/ppp/options"))
PLUGIN = _elf(_strings("PPPoE plugin from pppd %s", "pppoe_check_options", "rp_pppoe_ac"), etype=3)


def test_pppd_release_from_its_plugin_directory_path():
    db = get_database()
    strings = [(0, "pppd version %s"), (20, "/usr/lib/pppd/2.4.9"), (40, "Plugin %s is for pppd version %s")]
    hits = [h for h in db.scan_hinted(strings, "pppd") if h.sig == "pppd"]
    assert [h.version for h in hits] == ["2.4.9"]
    # a program that is not pppd (a pppd plugin host built against the same directory) is not read this way
    assert not [h for h in db.scan_hinted(strings, "nm-pppd-plugin.so") if h.sig == "pppd"]


def test_pppd_and_its_plugins_are_the_ppp_project(tmp_path: Path):
    img = tmp_path / "fw.tar"
    _tar(img, {"/usr/sbin/pppd": PPPD, "/usr/lib/pppd/2.4.7/rp-pppoe.so": PLUGIN})
    r = scan(img, tmp_path / "w", isolate=False)
    named = {c.name: c for c in r.components if c.type != "cryptographic-asset" and c.files}
    assert "pppd" not in named and "rp-pppoe" not in named
    ppp = named["ppp"]
    assert ppp.version == "2.4.7"
    assert sorted(f.rsplit("/", 1)[-1] for f in ppp.files) == ["pppd", "rp-pppoe.so"]
    assert "point-to-point_protocol" in (ppp.cpe or "")


def test_another_projects_pppd_plugin_is_not_ppp(tmp_path: Path):
    # NetworkManager's plugin installed beside ppp's in pppd's plugin directory is not ppp's
    img = tmp_path / "fw.tar"
    _tar(img, {"/usr/sbin/pppd": PPPD, "/usr/lib/pppd/2.4.7/pppoe.so": PLUGIN,
               "/usr/lib/pppd/2.4.7/nm-acme-pppd-plugin.so": _elf(_strings("nm-acme-pppd-plugin"), etype=3)})
    r = scan(img, tmp_path / "w", isolate=False)
    ppp = next(c for c in r.components if c.name == "ppp")
    assert sorted(f.rsplit("/", 1)[-1] for f in ppp.files) == ["pppd", "pppoe.so"]
