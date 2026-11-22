"""PyInstaller one-file executables: bundled members are unpacked, the executable stays a leaf."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from firmbom.extract.handlers.pyinstaller import MAGIC, find_cookie, parse_toc
from firmbom.scan import scan

from test_build_paths import _elf, _tar

METADATA = b"Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\nLicense: Apache 2.0\n"


def pyinstaller_app(members: list[tuple[str, bytes, str, bool]], pyver: int = 311) -> bytes:
    data, toc = b"", b""
    for name, blob, typ, compress in members:
        stored = zlib.compress(blob) if compress else blob
        nm = name.encode() + b"\0"
        nm += b"\0" * (-(18 + len(nm)) % 16)
        toc += struct.pack("!IIIIBc", 18 + len(nm), len(data), len(stored), len(blob), int(compress), typ.encode()) + nm
        data += stored
    pkg_len = len(data) + len(toc) + 88
    cookie = struct.pack("!8sIIii64s", MAGIC, pkg_len, len(data), len(toc), pyver, b"libpython3.11.so.1.0")
    return data + toc + cookie


def test_cookie_and_toc():
    arch = pyinstaller_app([("a.txt", b"hello", "x", True), ("pyimod01", b"code", "m", False)])
    import io

    blob = b"\x7fELF" + b"\0" * 2000 + arch
    c = find_cookie(io.BytesIO(blob), len(blob))
    assert c["python"] == "3.11" and c["pylib"] == "libpython3.11.so.1.0" and c["start"] == 2004
    toc = blob[c["start"] + c["toc"]:c["start"] + c["toc"] + c["toc_len"]]
    assert [(e[4], e[5]) for e in parse_toc(toc)] == [("x", "a.txt"), ("m", "pyimod01")]


def test_frozen_app_members(tmp_path: Path):
    app = _elf(b"pyi-runtime-tmpdir", b"PYINSTALLER_STRIP") + pyinstaller_app([
        ("requests-2.31.0.dist-info/METADATA", METADATA, "x", True),
        ("struct", b"\x00" * 40, "o", False),
        ("PYZ-00.pyz", b"PYZ\0" + b"\0" * 60, "z", False),
    ])
    img = tmp_path / "gw.tar"
    _tar(img, {"/opt/gw/gateway-agent": app})
    r = scan(img, tmp_path / "w", isolate=False)
    comps = {(c.name, c.version) for c in r.components}
    assert ("requests", "2.31.0") in comps
    # the frozen executable itself is still analysed as a file of the image
    assert any(f.endswith("/opt/gw/gateway-agent") for c in r.components for f in c.files)
