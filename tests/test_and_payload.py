"""Android A/B update payload (and_payload.py).

``acme_payload.bin`` was written with the official ``update_metadata.proto`` (protoc output, see
tests/fixtures/and/README.md); the image digest below is the SHA-256 of the system image the generator composed.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import and_payload

FX = Path(__file__).parent / "fixtures" / "and"
SYSTEM_SHA = "e8e8120ec2ffcebe9cf67525f240f17dc06f35970e3fa8f67f732701a254d78b"
BASE_SHA = hashlib.sha256(b"base vendor build").hexdigest()


def _scan(tmp_path: Path, data: bytes, name: str = "payload.bin"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def _imgs(tree) -> dict[str, object]:
    return {n.path.rsplit("/", 1)[-1]: n for n in tree.nodes if n.path.endswith(".img")}


def test_full_partition_is_rebuilt_and_verified(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_payload.bin").read_bytes())
    root = tree.nodes[0]
    assert root.fmt == "android-ota"
    imgs = _imgs(tree)
    assert list(imgs) == ["system.img"]
    data = tree.blob_path(imgs["system.img"]).read_bytes()
    assert len(data) == 10 * 4096 and hashlib.sha256(data).hexdigest() == SYSTEM_SHA
    ota = root.meta["format_info"]["ota"]
    (part,) = ota["partitions"]
    assert part["name"] == "system" and part["verified"] is True and part["operations"] == 4
    assert part["operation_hashes_checked"] == 3 and part["version"] == "20261105"
    assert ota["block_size"] == 4096 and ota["minor_version"] == 0 and ota["incremental"] is False
    assert ota["security_patch_level"] == "2026-11-05" and ota["max_timestamp"] == 1790000000
    assert ota["dynamic"]["groups"] == [{"name": "acme_dynamic_partitions", "size": 1 << 30,
                                         "partitions": ["system", "vendor"]}]
    assert ota["dynamic"]["vabc_enabled"] is True and ota["dynamic"]["vabc_compression"] == "lz4"
    assert ota["apex"] == [{"package": "com.acme.runtime", "version": 340090000, "compressed": True}]


def test_delta_partition_is_named_closed_with_the_base_it_needs(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_payload.bin").read_bytes())
    root = tree.nodes[0]
    (closed,) = root.meta["format_info"]["ota"]["closed"]
    assert closed["name"] == "vendor"
    assert "SOURCE_COPY" in closed["reason"] and BASE_SHA in closed["reason"]
    assert any("vendor" in w and "incremental" in w for w in root.meta["warnings"])


def test_damaged_operation_blob_withholds_the_partition(tmp_path):
    good = (FX / "acme_payload.bin").read_bytes()
    mlen = struct.unpack_from(">Q", good, 12)[0]
    data_start = 24 + mlen
    bad = bytearray(good)
    bad[data_start + 100] ^= 0xFF  # inside the first REPLACE blob
    tree = _scan(tmp_path, bytes(bad))
    assert "system.img" not in _imgs(tree)
    reasons = [c["reason"] for c in tree.nodes[0].meta["format_info"]["ota"]["closed"] if c["name"] == "system"]
    assert reasons and "fail their SHA-256" in reasons[0]


def test_truncated_payload_names_the_partition_it_lost(tmp_path):
    good = (FX / "acme_payload.bin").read_bytes()
    tree = _scan(tmp_path, good[:-9000])
    assert "system.img" not in _imgs(tree)
    reasons = [c["reason"] for c in tree.nodes[0].meta["format_info"]["ota"]["closed"] if c["name"] == "system"]
    assert reasons and "truncated" in reasons[0]


def test_whole_image_hash_mismatch_withholds_the_partition(tmp_path):
    """The operation blobs agree with their hashes but the partition hash in the manifest does not match."""
    good = bytearray((FX / "acme_payload.bin").read_bytes())
    needle = bytes.fromhex(SYSTEM_SHA)
    at = good.find(needle)
    assert at > 0
    good[at] ^= 1
    tree = _scan(tmp_path, bytes(good))
    assert "system.img" not in _imgs(tree)
    assert any("new_partition_info.hash" in c["reason"] for c in tree.nodes[0].meta["format_info"]["ota"]["closed"])


def test_hostile_manifests_are_rejected(tmp_path):
    hdr = b"CrAU" + struct.pack(">QQI", 2, 1 << 40, 0)
    assert _scan(tmp_path / "a", hdr + b"\x00" * 64).nodes[0].fmt != "android-ota"
    hdr = b"CrAU" + struct.pack(">QQI", 3, 4, 0)
    assert _scan(tmp_path / "b", hdr + b"\x00" * 64).nodes[0].fmt != "android-ota"
    # a manifest that is not protobuf (a length-delimited field running off its end)
    junk = bytes([0x6A, 0xFF, 0x7F]) + b"\x01" * 5
    hdr = b"CrAU" + struct.pack(">QQI", 2, len(junk), 0)
    assert _scan(tmp_path / "c", hdr + junk).nodes[0].fmt != "android-ota"


def test_manifest_with_no_partitions_is_not_a_payload():
    import pytest
    from firmbom.extract.base import NotThisFormat
    with pytest.raises(NotThisFormat):
        and_payload.parse_manifest(bytes([0x18, 0x80, 0x20]))  # only a block size


def test_absurd_extent_is_refused_not_allocated(tmp_path):
    """A manifest that wants a petabyte partition must be skipped with a reason, never written."""
    from firmbom.extract.base import ExtractContext  # noqa: F401
    big = _make_payload(dst_start=1 << 50, nblocks=1)
    tree = _scan(tmp_path, big)
    assert "system.img" not in _imgs(tree)


def _make_payload(dst_start: int, nblocks: int) -> bytes:
    """A one-op payload written by hand: field numbers from update_metadata.proto."""
    def var(n: int) -> bytes:
        out = b""
        while True:
            b = n & 0x7F
            n >>= 7
            out += bytes([b | (0x80 if n else 0)])
            if not n:
                return out

    def fld(no: int, wt: int, payload: bytes) -> bytes:
        return var(no << 3 | wt) + (var(len(payload)) + payload if wt == 2 else payload)

    ext = fld(1, 0, var(dst_start)) + fld(2, 0, var(nblocks))
    op = fld(1, 0, var(0)) + fld(2, 0, var(0)) + fld(3, 0, var(4)) + fld(6, 2, ext)
    part = fld(1, 2, b"system") + fld(8, 2, op)
    man = fld(3, 0, var(4096)) + fld(13, 2, part)
    return b"CrAU" + struct.pack(">QQI", 2, len(man), 0) + man + b"abcd"
