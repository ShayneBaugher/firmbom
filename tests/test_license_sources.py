"""Licences and origin from secondary sources: SPDX-listed ids, licence files, archive policy."""

from __future__ import annotations

from pathlib import Path

import pytest

from firmbom.analyze.detectors._util import classify_origin
from firmbom.scan import scan

from test_build_paths import _tar


@pytest.mark.parametrize("lic, origin", [
    ("Python-2.0", "open-source"), ("CC-BY-4.0", "open-source"), ("Unicode-3.0", "open-source"),
    ("GPL-2.0-only WITH Linux-syscall-note", "open-source"), ("Expat", "open-source"),
    ("CC-BY-NC-4.0", "unknown"), ("CC-BY-NC-SA-4.0", "unknown"), ("BUSL-1.1", "unknown"), ("JSON", "unknown"),
    ("Apache-2.0 OR BUSL-1.1", "open-source"), ("Proprietary", "proprietary"), ("foo", "unknown"),
])
def test_spdx_listed_licences_are_open_source(lic, origin):
    assert classify_origin([lic]) == origin


BSD3 = (b"Copyright 2020 (c) Someone\n\nRedistribution and use in source and binary forms, with or without "
        b"modification, are permitted provided that the following conditions are met:\n\n"
        b"1. Redistributions of source code must retain the above copyright notice, this list of conditions "
        b"and the following disclaimer.\n\n2. Redistributions in binary form must reproduce the above "
        b"copyright notice, this list of conditions and the following disclaimer in the documentation "
        b"and/or other materials provided with the distribution.\n\n3. Neither the name of the copyright "
        b"holder nor the names of its contributors may be used to endorse or promote products derived from "
        b"this software without specific prior written permission.\n\nTHIS SOFTWARE IS PROVIDED BY THE "
        b"COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\" AND ANY EXPRESS OR IMPLIED WARRANTIES\n")
MIT = (b"MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this "
       b"software and associated documentation files (the \"Software\"), to deal in the Software without "
       b"restriction\n")


def test_python_and_npm_licence_files(tmp_path: Path):
    sp = "/usr/lib/python3.12/site-packages"
    nm = "/usr/lib/node_modules/app/node_modules"
    img = tmp_path / "r.tar"
    _tar(img, {
        f"{sp}/aiomqtt-2.3.2.dist-info/METADATA": (
            b"Metadata-Version: 2.1\nName: aiomqtt\nVersion: 2.3.2\n"
            b"Author-email: Ann Lee <ann@example.org>, Bo <bo@example.org>\nLicense-File: LICENSE\n"
            b"Classifier: License :: OSI Approved :: BSD License\n"),
        f"{sp}/aiomqtt-2.3.2.dist-info/licenses/LICENSE": BSD3,
        f"{sp}/vague-1.0.dist-info/METADATA": (
            b"Metadata-Version: 2.1\nName: vague\nVersion: 1.0\nClassifier: License :: OSI Approved :: BSD License\n"),
        f"{nm}/as-sink/package.json": b'{"name": "as-sink", "version": "0.5.3"}',
        f"{nm}/as-sink/LICENSE.md": MIT,
        f"{nm}/seefile/package.json": b'{"name": "seefile", "version": "1.0.0", "license": "SEE LICENSE IN COPYING.txt"}',
        f"{nm}/seefile/COPYING.txt": MIT,
    })
    comps = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components}
    a = comps["aiomqtt"]
    assert "BSD-3-Clause" in str(a.licenses) and a.origin == "open-source"
    assert a.supplier == "Ann Lee, Bo"
    assert comps["vague"].origin == "open-source" and not comps["vague"].licenses
    assert "MIT" in str(comps["as-sink"].licenses) and comps["as-sink"].origin == "open-source"
    assert "MIT" in str(comps["seefile"].licenses)


def _status(*paras: str) -> bytes:
    return ("\n\n".join(paras) + "\n").encode()


def test_dpkg_copyright_stanzas_and_archive_policy(tmp_path: Path):
    ub = "Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>"
    img = tmp_path / "u.tar"
    _tar(img, {
        "/etc/os-release": b"ID=ubuntu\nVERSION_ID=24.04\n",
        "/var/lib/dpkg/status": _status(
            f"Package: multi\nStatus: install ok installed\nVersion: 1.0-1\nSection: libs\n{ub}",
            f"Package: freeform\nStatus: install ok installed\nVersion: 2.0-1\nSection: utils\n{ub}",
            f"Package: stripped\nStatus: install ok installed\nVersion: 3.0-1\nSection: utils\n{ub}",
            f"Package: nvidia-blob\nStatus: install ok installed\nVersion: 4.0-1\nSection: restricted/misc\n{ub}",
            "Package: vendorpkg\nStatus: install ok installed\nVersion: 5.0\nSection: misc\n"
            "Maintainer: Acme <ops@acme.example>"),
        "/usr/share/doc/multi/copyright": (
            b"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n"
            b"Files: *\nCopyright: 2020 A\nLicense: GPL-2+\n\nFiles: lib/*\nCopyright: 2020 B\nLicense: LGPL-2.1+\n\n"
            b"License: GPL-2+\n This program is free software\n"),
        "/usr/share/doc/freeform/copyright": (
            b"This package is under the GNU GPL.\n\nOn Debian systems, the complete text of the GNU General "
            b"Public License version 2 can be found in /usr/share/common-licenses/GPL-2.\n"),
    })
    comps = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components}
    lic = str(comps["multi"].licenses)
    assert "'GPL-2+'" in lic and "'LGPL-2.1+'" in lic  # raw here; SPDX ids at output
    assert "GPL-2" in str(comps["freeform"].licenses)
    s = comps["stripped"]
    assert s.origin == "open-source" and not s.licenses
    assert s.properties.get("firmbom:origin_basis")
    assert comps["nvidia-blob"].origin == "unknown"
    assert comps["vendorpkg"].origin == "unknown"
