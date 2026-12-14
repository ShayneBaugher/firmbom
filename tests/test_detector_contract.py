"""The detector contract (plan step 4.4): every registered detector, on real trees, never raises and hands the
labeler well-formed sightings.

The trees are the repository's filesystem fixtures (squashfs, ext4, EROFS, UBI, JFFS2) and a small root filesystem
written here with the files detectors look for (package databases, release files, ELF headers, a kernel module, a
firmware blob, licence and config files). A detector that raises shows up in the scan's errors as
"detector <name>"; one that fails to import, as "detector module <name>".
"""

from __future__ import annotations

from pathlib import Path

import pytest

from firmbom.analyze.detectors import detectors
from firmbom.model import ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN, Candidate, Evidence
from firmbom.output.candidates import read_candidates
from firmbom.scan import scan

FIXTURES = Path(__file__).parent / "fixtures"
IMAGES = ["fs_a/squashfs-gzip.sqsh", "fs_a/ext4.img", "erofs/plain.erofs", "fs_b/ubi.img", "fs_b/jffs2_le.img",
          "squashfs_legacy/sq40-le-gzip.sqsh"]
ORIGINS = {ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN}


def _elf(extra: bytes = b"") -> bytes:
    # a 64-bit little-endian ELF header (x86-64 shared object) followed by printable text detectors read
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4], hdr[5], hdr[6] = 2, 1, 1
    hdr[16:18] = (3).to_bytes(2, "little")
    hdr[18:20] = (62).to_bytes(2, "little")
    return bytes(hdr) + b"\x00" * 64 + extra


def _rootfs(tmp: Path) -> Path:
    r = tmp / "rootfs"
    files = {
        "etc/os-release": b'NAME="Acme Linux"\nVERSION_ID="1.0"\nID=acme\n',
        "etc/openwrt_release": b"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.3'\nDISTRIB_ARCH='mips_24kc'\n",
        "usr/lib/opkg/status": b"Package: foo\nVersion: 1.2.3-1\nStatus: install user installed\n"
                               b"Architecture: mips_24kc\n\n",
        "usr/lib/opkg/info/foo.list": b"/usr/bin/foo\n",
        "var/lib/dpkg/status": b"Package: bar\nStatus: install ok installed\nVersion: 2.0-1\nArchitecture: amd64\n\n",
        "usr/bin/foo": _elf(b"foo version 1.2.3\x00usage: foo [-h]\x00"),
        "usr/lib/libz.so.1": _elf(b"deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly and Mark Adler\x00"),
        "lib/modules/5.15.0/kernel/drivers/acme.ko": _elf(b"vermagic=5.15.0 SMP mod_unload\x00license=GPL\x00"),
        "lib/firmware/acme/fw.bin": b"\x00" * 128 + b"ACME FW v3.2.1\x00" + bytes(range(256)) * 4,
        "usr/share/licenses/foo/COPYING": b"Permission is hereby granted, free of charge, to any person obtaining "
                                          b"a copy of this software (MIT License)\n",
        "etc/config/network": b"config interface 'lan'\n\toption proto 'static'\n",
        "www/index.html": b"<html><body>Acme router</body></html>\n",
        "usr/lib/python3.11/site-packages/acme-1.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: acme\n"
                                                                        b"Version: 1.0\n",
        "package.json": b'{"name": "acme-ui", "version": "0.3.0"}\n',
    }
    for rel, data in files.items():
        p = r / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return r


def _check_candidate(c: Candidate) -> list[str]:
    bad = []
    if not isinstance(c.name, str) or not c.name.strip():
        bad.append("empty name")
    if c.version is not None and (not isinstance(c.version, str) or not c.version.strip()):
        bad.append(f"version {c.version!r}")
    if c.origin not in ORIGINS:
        bad.append(f"origin {c.origin!r}")
    if not isinstance(c.type, str) or not c.type:
        bad.append(f"type {c.type!r}")
    if not all(isinstance(f, str) and f for f in c.files):
        bad.append("a file that is not a path")
    if not all(isinstance(lic, str) and lic for lic in c.licenses):
        bad.append(f"licences {c.licenses!r}")
    if not all(isinstance(k, str) for k in c.properties):
        bad.append("a property key that is not a string")
    for e in c.evidence:
        if not isinstance(e, Evidence) or not e.method or not isinstance(e.detail, str):
            bad.append(f"evidence {e!r}"[:200])
        elif not 0.0 <= float(e.confidence) <= 1.0:
            bad.append(f"confidence {e.confidence} ({e.method})")
    return bad


def _scan(src: Path, tmp: Path) -> tuple[list[dict], list[Candidate]]:
    dump = tmp / "cands.json"
    res = scan(src, tmp / "w", isolate=False, no_packs=True, dump_candidates=dump)
    return res.errors, read_candidates(dump)


def test_every_detector_module_imports():
    from firmbom.analyze.detectors import IMPORT_ERRORS

    found = detectors()
    assert found and not IMPORT_ERRORS, IMPORT_ERRORS


@pytest.mark.parametrize("image", IMAGES + ["rootfs"])
def test_detectors_never_raise_and_hand_over_well_formed_sightings(image, tmp_path):
    src = _rootfs(tmp_path) if image == "rootfs" else FIXTURES / image
    if not src.exists():
        pytest.skip(f"fixture {image} not present")
    errors, cands = _scan(src, tmp_path)
    raised = [e for e in errors if str(e.get("where", "")).startswith("detector")]
    assert not raised, raised
    problems = {f"{c.name} {c.version}": p for c in cands for p in [_check_candidate(c)] if p}
    assert not problems, problems
    if image == "rootfs":
        names = {c.name for c in cands}
        assert {"foo", "bar"} <= names  # the package databases were read
