"""Shipped files compared with the digests their package database recorded."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from firmbom.analyze.detectors.pkg_apk import apk_digest
from firmbom.scan import scan

from test_build_paths import _tar


def test_apk_digest_forms():
    sha1 = hashlib.sha1(b"x").digest()
    assert apk_digest("Q1" + base64.b64encode(sha1).decode()) == ("sha1", sha1.hex())
    assert apk_digest("Q1!!notbase64") is None
    assert apk_digest("d41d8cd98f00b204e9800998ecf8427e") == ("md5", "d41d8cd98f00b204e9800998ecf8427e")


def test_dpkg_md5sums(tmp_path: Path):
    good, patched = b"#!/bin/sh\necho ok\n", b"#!/bin/sh\necho backdoor\n"
    md5 = lambda b: hashlib.md5(b).hexdigest()  # noqa: E731
    img = tmp_path / "deb.tar"
    _tar(img, {
        "/etc/os-release": b"ID=debian\n",
        "/var/lib/dpkg/status": b"Package: tool\nStatus: install ok installed\nVersion: 1.0\nArchitecture: all\n\n"
                                b"Package: clean\nStatus: install ok installed\nVersion: 2.0\nArchitecture: all\n\n",
        "/var/lib/dpkg/info/tool.list": b"/usr/bin/tool\n/usr/bin/helper\n",
        "/var/lib/dpkg/info/tool.md5sums": f"{md5(good)}  usr/bin/tool\n{md5(good)}  usr/bin/helper\n".encode(),
        "/var/lib/dpkg/info/clean.list": b"/usr/bin/clean\n",
        "/var/lib/dpkg/info/clean.md5sums": f"{md5(good)}  usr/bin/clean\n".encode(),
        "/usr/bin/tool": patched, "/usr/bin/helper": good, "/usr/bin/clean": good,
    })
    by = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components}
    assert by["tool"].properties["firmbom:modified_files"] == "/usr/bin/tool"
    assert by["tool"].properties["firmbom:integrity_checked_files"] == "2"
    assert "firmbom:modified_files" not in by["clean"].properties


def test_apk_sha1_and_config_files(tmp_path: Path):
    q1 = lambda b: "Q1" + base64.b64encode(hashlib.sha1(b).digest()).decode()  # noqa: E731
    db = (f"P:svc\nV:1-r0\nF:usr/bin\nR:svc\nZ:{q1(b'orig')}\nF:etc\nR:svc.conf\nZ:{q1(b'default')}\n\n")
    img = tmp_path / "alpine.tar"
    _tar(img, {"/etc/os-release": b"ID=alpine\n", "/lib/apk/db/installed": db.encode(),
               "/usr/bin/svc": b"orig", "/etc/svc.conf": b"edited"})
    svc = next(c for c in scan(img, tmp_path / "w", isolate=False).components if c.name == "svc")
    assert "firmbom:modified_files" not in svc.properties
    assert svc.properties["firmbom:modified_config_files"] == "/etc/svc.conf"
