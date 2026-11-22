"""Shipped .rpm and .deb package files: their identity and payload files."""

from __future__ import annotations

import gzip
import io
import struct
import tarfile
from pathlib import Path

from firmbom.extract.handlers.rpm import parse
from firmbom.scan import scan


def _cpio(files: dict[str, bytes]) -> bytes:
    out = b""
    for i, (name, data) in enumerate(list(files.items()) + [("TRAILER!!!", b"")]):
        nb = name.encode() + b"\x00"
        mode = 0o100755 if name != "TRAILER!!!" else 0
        hdr = b"070701" + b"".join(b"%08X" % v for v in (i + 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0))
        out += hdr + nb + b"\x00" * ((-(len(hdr) + len(nb))) % 4) + data + b"\x00" * ((-len(data)) % 4)
    return out


def _header(entries: list[tuple[int, int, bytes, int]]) -> bytes:
    index, store = b"", b""
    for tag, typ, value, count in entries:
        if typ == 4:
            store += b"\x00" * ((-len(store)) % 4)
        index += struct.pack(">IIII", tag, typ, len(store), count)
        store += value
    return b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(">II", len(entries), len(store)) + index + store


def _rpm(tags: dict[int, str], payload: bytes) -> bytes:
    # magic, major, minor, type, archnum, name[66], osnum, signature type, reserved[16]
    lead = (b"\xed\xab\xee\xdb\x03\x00" + b"\x00\x00" + b"\x00\x01" + b"acme-tool-1.4.2-3".ljust(66, b"\x00")
            + b"\x00\x01\x00\x05" + bytes(16))
    assert len(lead) == 96
    sig = _header([(1000, 4, struct.pack(">I", 1234), 1)])
    sig += b"\x00" * ((-len(sig)) % 8)
    main = _header([(t, 6, v.encode() + b"\x00", 1) for t, v in sorted(tags.items())])
    return lead + sig + main + payload


TAGS = {1000: "acme-tool", 1001: "1.4.2", 1002: "3.el9", 1004: "Acme diagnostics tool", 1011: "Acme Devices",
        1014: "MIT", 1022: "aarch64", 1124: "cpio", 1125: "gzip"}


def _deb() -> bytes:
    def tgz(files: dict[str, bytes]) -> bytes:
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return gzip.compress(raw.getvalue(), mtime=0)

    members = [(b"debian-binary", b"2.0\n"),
               (b"control.tar.gz", tgz({"./control": b"Package: acme-agent\nVersion: 2.1.0-1\nArchitecture: arm64\n"
                                                    b"Maintainer: Acme Devices <dev@acme.example>\n"
                                                    b"Description: Acme agent\n"})),
               (b"data.tar.gz", tgz({"./usr/bin/acme-agent": b"#!/bin/sh\necho acme\n" * 30}))]
    out = b"!<arch>\n"
    for name, data in members:
        out += (name + b"/").ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"100644".ljust(8) \
            + str(len(data)).encode().ljust(10) + b"`\n" + data + (b"\n" if len(data) % 2 else b"")
    return out


def test_rpm_header():
    blob = _rpm(TAGS, gzip.compress(_cpio({"./usr/bin/acme-tool": b"x" * 100}), mtime=0))
    tags, payload = parse(io.BytesIO(blob), 0, len(blob))
    assert (tags["name"], tags["version"], tags["release"], tags["arch"]) == ("acme-tool", "1.4.2", "3.el9", "aarch64")
    assert blob[payload:payload + 2] == b"\x1f\x8b"


def test_shipped_rpm_and_deb(tmp_path: Path):
    d = tmp_path / "repo"
    d.mkdir()
    (d / "acme-tool-1.4.2-3.el9.aarch64.rpm").write_bytes(
        _rpm(TAGS, gzip.compress(_cpio({"./usr/bin/acme-tool": b"\x7fELF" + bytes(700),
                                        "./usr/share/doc/acme-tool/README": b"Acme tool\n" * 20}), mtime=0)))
    (d / "acme-agent_2.1.0-1_arm64.deb").write_bytes(_deb())
    r = scan(d, tmp_path / "w", isolate=False)
    by = {c.name: c for c in r.components}
    t = by["acme-tool"]
    assert t.version == "1.4.2-3.el9" and t.supplier == "Acme Devices" and t.licenses == ["MIT"]
    assert t.purl.startswith("pkg:rpm/") and t.type == "application"
    assert any(f.endswith("/usr/bin/acme-tool") for f in t.files)
    assert t.properties["firmbom:package_file"].endswith(".rpm")
    a = by["acme-agent"]
    assert a.version == "2.1.0-1" and a.supplier == "Acme Devices" and a.purl.startswith("pkg:deb/")
    assert any(f.endswith("/usr/bin/acme-agent") for f in a.files)
