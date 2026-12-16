"""Mender artifacts (and3_mender.py)."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FX = Path(__file__).parent / "fixtures" / "and3"
PAYLOAD_SHA = "17ec579d0f682e4906b70c933239d6515fd7c3973e9da272e80ac1f4605638b6"  # `mender-artifact read` checksum


def _scan(tmp_path: Path, data: bytes, name: str = "update.mender"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def _info(tree):
    return tree.nodes[0].meta["format_info"]["mender"]


@pytest.mark.parametrize("name,rel,devices", [("acme_gzip.mender", "acme-rel-7", ["acme-board", "acme-board2"]),
                                              ("acme_lzma.mender", "acme-rel-8", ["acme-board"])])
def test_artifact_facts_and_manifest_checks(tmp_path, name, rel, devices):
    tree = _scan(tmp_path, (FX / name).read_bytes())
    assert tree.nodes[0].fmt == "mender"
    info = _info(tree)
    assert info["format_version"] == 3 and info["artifact_name"] == rel and info["device_types"] == devices
    assert info["payload_types"] == ["rootfs-image"] and info["signed"] is False
    assert set(info["checks"]) == {"version", "data/0000/payload.img", "header.tar.gz" if "gzip" in name else
                                   next(k for k in info["checks"] if k.startswith("header.tar"))}
    assert set(info["checks"].values()) == {"verified"}
    assert not tree.nodes[0].meta.get("warnings")
    # the payload still opens through the generic path (decompress, tar)
    import hashlib
    node = next(n for n in tree.nodes if n.path.endswith("payload.img"))
    assert hashlib.sha256(tree.blob_path(node).read_bytes()).hexdigest() == PAYLOAD_SHA


def test_signed_artifact_names_its_signature(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_signed.mender").read_bytes())
    info = _info(tree)
    assert info["signed"] is True and "manifest.sig" in info["members"]
    assert any("signature is not verified" in w for w in tree.nodes[0].meta["warnings"])
    assert set(info["checks"].values()) == {"verified"}


def _rewrite(data: bytes, member: str, edit) -> bytes:
    """The artifact with one member's bytes changed."""
    src = tarfile.open(fileobj=io.BytesIO(data))
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as dst:
        for ti in src:
            body = src.extractfile(ti).read() if ti.isfile() else None
            if ti.name == member:
                body = edit(body)
                ti.size = len(body)
            dst.addfile(ti, io.BytesIO(body) if body is not None else None)
    return out.getvalue()


def test_changed_payload_and_header_break_the_manifest_check(tmp_path):
    data = (FX / "acme_gzip.mender").read_bytes()
    import gzip

    def flip_payload(blob: bytes) -> bytes:
        raw = bytearray(gzip.decompress(blob))
        i = raw.find(b"alpha")
        raw[i] = ord("A")
        return gzip.compress(bytes(raw))
    t = _scan(tmp_path / "a", _rewrite(data, "data/0000.tar.gz", flip_payload))
    assert _info(t)["checks"]["data/0000/payload.img"] == "MISMATCH"
    assert any("payload.img" in w for w in t.nodes[0].meta["warnings"])
    t = _scan(tmp_path / "b", _rewrite(data, "header.tar.gz", lambda b: b + b"x"))
    assert _info(t)["checks"]["header.tar.gz"] == "MISMATCH"
    t = _scan(tmp_path / "c", _rewrite(data, "version", lambda b: b.replace(b'"version":3', b'"version":3 ')))
    assert _info(t)["checks"]["version"] == "MISMATCH"


def test_other_tars_and_wrong_version_documents_are_ordinary_tars(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        ti = tarfile.TarInfo("version")
        body = b'{"format":"other","version":1}'
        ti.size = len(body)
        t.addfile(ti, io.BytesIO(body))
    tree = _scan(tmp_path / "a", buf.getvalue(), "x.tar")
    assert tree.nodes[0].fmt == "tar"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        ti = tarfile.TarInfo("notversion")
        ti.size = 3
        t.addfile(ti, io.BytesIO(b"abc"))
    assert _scan(tmp_path / "b", buf.getvalue(), "y.tar").nodes[0].fmt == "tar"


def test_truncated_artifact_does_not_crash(tmp_path):
    data = (FX / "acme_gzip.mender").read_bytes()
    tree = _scan(tmp_path, data[:5000])
    assert tree.nodes[0].fmt in ("mender", "tar")
