"""A filesystem that follows a compressed stream in the same file is found (kernel stream, then rootfs)."""

from __future__ import annotations

import gzip
import io
import tarfile
from pathlib import Path

from firmbom.extract.engine import Extractor


def _tar(files: dict[str, bytes]) -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for k, v in files.items():
            ti = tarfile.TarInfo(k)
            ti.size = len(v)
            t.addfile(ti, io.BytesIO(v))
    return b.getvalue()


def test_archive_after_a_gzip_stream_is_extracted(tmp_path: Path):
    kernel = gzip.compress(b"Linux version 5.4.1 kernel image " * 300)
    rootfs = _tar({"etc/hostname": b"box\n" * 40, "usr/lib/libx.so": b"lib" * 900, "bin/tool": b"t" * 700})
    img = tmp_path / "fw.bin"
    img.write_bytes(kernel + rootfs + b"\xff" * 256)
    tree = Extractor(tmp_path / "w").scan(img)
    names = [n.path for n in tree.nodes if n.kind == "file"]
    assert any(p.endswith("etc/hostname") for p in names) and any(p.endswith("bin/tool") for p in names), names
