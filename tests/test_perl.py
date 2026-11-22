"""CPAN modules from .packlist and cpanminus install.json."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom.analyze.detectors.perl import module_version
from firmbom.scan import scan

from test_build_paths import _tar

ARCH = "/usr/lib/perl5/site_perl/5.36.0/arm-linux"


def test_module_version_forms():
    assert module_version("package Foo;\nour $VERSION = '4.03';\n") == "4.03"
    assert module_version("$Foo::Bar::VERSION = \"1.2_01\";") == "1.2_01"
    assert module_version("package Foo::Bar v2.1.0;\n", "Foo::Bar") == "2.1.0"
    assert module_version("our $VERSION = qv('1.4');") == "1.4"
    assert module_version("# no version") is None


def test_packlist_and_cpanm_meta(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {
        "/rootfs/etc/hostname": b"dev\n",
        f"/rootfs{ARCH}/JSON/XS.pm": b"package JSON::XS;\nour $VERSION = '4.03';\n1;\n",
        f"/rootfs{ARCH}/auto/JSON/XS/XS.so": b"\x7fELF-not-really" + b"\0" * 64,
        f"/rootfs{ARCH}/auto/JSON/XS/.packlist":
            f"{ARCH}/JSON/XS.pm\n{ARCH}/auto/JSON/XS/XS.so type=file\n/usr/bin/json_xs\n".encode(),
        "/rootfs/usr/bin/json_xs": b"#!/usr/bin/perl\nuse JSON::XS;\n",
        f"/rootfs{ARCH}/.meta/Try-Tiny-0.31/install.json":
            json.dumps({"name": "Try::Tiny", "dist": "Try-Tiny-0.31", "version": "0.31"}).encode(),
        f"/rootfs{ARCH}/.meta/Try-Tiny-0.31/MYMETA.json": json.dumps({"license": ["mit"]}).encode(),
    })
    comps = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components}
    xs = comps["JSON-XS"]
    assert xs.version == "4.03" and xs.purl.startswith("pkg:cpan/JSON-XS@4.03")
    assert any(f.endswith("/usr/bin/json_xs") for f in xs.files)
    tt = comps["Try-Tiny"]
    assert tt.version == "0.31" and tt.licenses == ["MIT"]
