"""Synology DSM packages: /var/packages/<pkg>/INFO and .spk packages (INFO + package.tgz) shipped as files.

The INFO bytes are taken from the Synology Package Developer Guide (INFO field examples) and shaped as the INFO
that SynoCommunity's spksrc build writes (mk/spksrc.spk.mk, the INFO target); see examples/SOURCES.txt.
"""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.pkg_synology import MAX_FIELD, component
from firmbom.analyze.detectors._util import parse_kv
from firmbom.scan import scan

from test_build_paths import _tar

# Synology developer guide, "Necessary Fields" examples (package and version as the guide gives them)
DOC_INFO = b'package="DownloadStation"\nversion="3.6-3263"\n'
# Synology developer guide, "Optional Fields" example line, one field per line as spksrc writes them
DOC_OPTIONAL = (b'thirdparty="yes"\nmaintainer="mycompany"\ndescription="mydescription"\ndistributor="mycompany"\n'
                b'silent_install="yes"\nsilent_uninstall="yes"\nsilent_upgrade="yes"\nos_min_ver="7.0-40000"\n'
                b'arch="noarch"\n')
# shaped as spksrc.spk.mk writes it (lines 211-237 and the checksum line 321)
SPKSRC_INFO = (b'package="tmux"\nversion="3.3a-1"\ndescription="Terminal multiplexer"\narch="x86_64"\n'
               b'maintainer="SynoCommunity"\nmaintainer_url="https://github.com/SynoCommunity"\ndistributor=""\n'
               b'distributor_url=""\nfirmware="7.0-40000"\nchecksum="0cc175b9c0f1b6a831c399e269772661"\n')


def _names(comps) -> set[str]:
    return {c.name for c in comps}


def _scan(tmp_path: Path, tag: str, files: dict[str, bytes]):
    img = tmp_path / f"{tag}.tar"
    _tar(img, files)
    return scan(img, tmp_path / f"w-{tag}", isolate=False).components


def test_helpers():
    info = parse_kv(DOC_INFO.decode())
    assert info == {"package": "DownloadStation", "version": "3.6-3263"}
    d = component(info, "/var/packages/DownloadStation/INFO", [], None)
    assert d.name == "DownloadStation" and d.version == "3.6-3263" and d.purl_type == "generic"
    assert component(parse_kv(DOC_OPTIONAL.decode()), "/var/packages/x/INFO", [], None) is None  # no package key
    c = component(parse_kv(SPKSRC_INFO.decode()), "/var/packages/tmux/INFO", [], None)
    assert c.name == "tmux" and c.version == "3.3a-1" and c.purl_type == "generic"
    assert c.supplier == "SynoCommunity" and c.properties["firmbom:arch"] == "x86_64"
    assert c.properties["firmbom:dsm_min_version"] == "7.0-40000" and c.type == "application"
    assert component(parse_kv('package="a/b"\nversion="1"\n'), "x", [], None) is None
    assert component(parse_kv('package="a:b"\nversion="1"\n'), "x", [], None) is None
    assert component(parse_kv('package="a"\nversion="1 2"\n'), "x", [], None) is None
    assert component(parse_kv('package="' + "A" * (MAX_FIELD + 1) + '"\n'), "x", [], None) is None
    long_desc = component(parse_kv('package="a"\ndescription="' + "d" * 50000 + '"\n'), "x", [], None)
    assert long_desc is not None and len(long_desc.description) == MAX_FIELD


def test_installed_registry(tmp_path: Path):
    comps = _scan(tmp_path, "inst", {
        "/etc/os-release": b"ID=synology\n",
        "/usr/lib/libfoo.so.1": b"lib",
        "/var/packages/tmux/INFO": SPKSRC_INFO,
    })
    c = next(c for c in comps if c.name == "tmux" and c.version)
    assert c.version == "3.3a-1" and c.purl == "pkg:generic/tmux@3.3a-1"
    assert c.supplier == "SynoCommunity"
    assert c.properties["firmbom:arch"] == "x86_64"
    assert any(e.method == "package-db:synology" for e in c.evidence)
    assert not any(f.endswith("/libfoo.so.1") for f in c.files)  # INFO lists no files: nothing owned


def test_shipped_spk(tmp_path: Path):
    # the .spk is a tar: the extractor unpacks it to <file>.spk/INFO and <file>.spk/package.tgz/...
    comps = _scan(tmp_path, "spk", {
        "/etc/os-release": b"ID=synology\n",
        "/upload/tmux.spk/INFO": SPKSRC_INFO,
        "/upload/tmux.spk/package.tgz/usr/local/bin/tmux": b"\x7fELF-not-real",
        "/upload/tmux.spk/scripts/start-stop-status": b"#!/bin/sh\n",
    })
    c = next(c for c in comps if c.name == "tmux" and c.version == "3.3a-1" and c.files)
    assert c.purl == "pkg:generic/tmux@3.3a-1"
    assert c.properties["firmbom:package_file"].endswith("/upload/tmux.spk")
    assert any(f.endswith("/tmux.spk/package.tgz/usr/local/bin/tmux") for f in c.files)
    assert not any("scripts" in f or f.endswith("/INFO") for f in c.files)


def test_malformed_inputs(tmp_path: Path):
    cases = {
        "empty": b"",
        "truncated": b'package="tmux\nversion="3.3a',
        "garbage": bytes(range(256)) * 4,
        "utf16": 'package="tmux"\nversion="3.3a-1"\n'.encode("utf-16"),
        "huge_name": b'package="' + b"A" * 300000 + b'"\nversion="1-1"\n',
    }
    for tag, data in cases.items():
        comps = _scan(tmp_path, f"bad-{tag}", {
            "/etc/os-release": b"ID=synology\n",
            "/upload/bad.spk/INFO": data,
            "/var/packages/bad/INFO": data,
        })
        assert not any(c.purl and c.purl.startswith("pkg:generic/tmux") for c in comps), tag
        assert "A" * 200 not in _names(comps), tag
