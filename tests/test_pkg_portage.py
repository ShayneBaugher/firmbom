"""Gentoo / ChromiumOS portage database."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.pkg_portage import gentoo_license, parse_contents, split_pf
from firmbom.output.licenses import normalize
from firmbom.scan import scan

from test_build_paths import _tar


def test_helpers():
    assert split_pf("openssl-3.0.13-r2") == ("openssl", "3.0.13-r2")
    assert split_pf("dbus-glib-0.112") == ("dbus-glib", "0.112")
    assert split_pf("libpng-1.6.43_p1") == ("libpng", "1.6.43_p1")
    assert gentoo_license("GPL-2+ || ( MIT BSD-2 ) ssl? ( openssl )") == "GPL-2+ AND (MIT OR BSD-2) AND openssl"
    assert normalize(gentoo_license("GPL-2+ || ( MIT BSD-2 ) ssl? ( openssl )"))[0] == \
        "GPL-2.0-or-later AND (MIT OR BSD-2-Clause) AND OpenSSL"
    assert parse_contents("dir /usr\nobj /usr/bin/my tool 0123abcd 1700000000\nsym /usr/lib/a.so -> a.so.1 1700000000\n") \
        == ["/usr/bin/my tool", "/usr/lib/a.so"]


def test_portage_db(tmp_path: Path):
    d = "/var/db/pkg/dev-libs/openssl-3.0.13-r2"
    img = tmp_path / "cros.tar"
    _tar(img, {
        "/etc/os-release": b"ID=chromiumos\n",
        "/usr/lib64/libssl.so.3": b"lib",
        f"{d}/PF": b"openssl-3.0.13-r2\n",
        f"{d}/CATEGORY": b"dev-libs\n",
        f"{d}/LICENSE": b"Apache-2.0\n",
        f"{d}/SLOT": b"0/3\n",
        f"{d}/CONTENTS": b"dir /usr\nobj /usr/lib64/libssl.so.3 abc 1\n",
    })
    c = next(c for c in scan(img, tmp_path / "w", isolate=False).components if c.name == "openssl" and c.version)
    assert c.version == "3.0.13-r2" and c.purl.startswith("pkg:ebuild/dev-libs/openssl@3.0.13-r2")
    assert c.licenses == ["Apache-2.0"] and c.properties["firmbom:portage_slot"] == "0/3"
    assert any(f.endswith("/usr/lib64/libssl.so.3") for f in c.files)
