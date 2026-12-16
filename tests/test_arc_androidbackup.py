"""Android backup (.ab): unencrypted opened, encrypted named, hostile inputs."""

from __future__ import annotations

import zlib
from pathlib import Path

from firmbom.extract.base import BlobStore, ExtractContext, Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_androidbackup as ab

FIX = Path(__file__).parent / "fixtures" / "arc" / "androidbackup"
WANT = {"_manifest": "079e8c8eac6b358ede9c7b8cbff8414c05c872dd94fb82d554ad23410ccfd5b7",
        "base.apk": "77562b347b5395abe570206e171c681c8f6fbcbcca2e3ebffb40826fb08ce7c3",
        "prefs.xml": "0e7e0f367fbaee4fde73b767e270d5ce9164952e7bd6f2f0bd1e0fb89d2920fa",
        "note.txt": "74cda53d53f36f8825e9fe60673caaca2c89a66bdf9d64c82df2c48ee95506b4"}


def scan(tmp: Path, data: bytes, name="backup.ab"):
    p = tmp / name
    p.write_bytes(data)
    return Extractor(tmp / "w").scan(p)


def test_scan_opens_tar_members(tmp_path):
    tree = scan(tmp_path, (FIX / "acme.ab").read_bytes())
    got = {n.path.rsplit("/", 1)[-1]: n.sha256 for n in tree.nodes if n.kind == "file"}
    for name, sha in WANT.items():
        assert got.get(name) == sha, (name, sorted(got))
    root = tree.nodes[0]
    assert root.fmt == "android-backup"


def test_header_fields():
    h = ab.parse_header((FIX / "acme.ab").read_bytes()[:200])
    assert h["version"] == 1 and h["compressed"] and h["encryption"] == "none"
    e = ab.parse_header((FIX / "acme-enc.ab").read_bytes()[:4096])
    assert e["encryption"] == "AES-256" and e["pbkdf2_rounds"] == 10000


def test_encrypted_is_named_not_extracted(tmp_path):
    tree = scan(tmp_path, (FIX / "acme-enc.ab").read_bytes())
    root = tree.nodes[0]
    assert root.fmt == "android-backup"
    assert not [n for n in tree.nodes if n.path.endswith("base.apk")]
    assert any("AES-256" in w for w in root.meta.get("warnings", [])), root.meta


def test_uncompressed_body_and_version5(tmp_path):
    data = (FIX / "acme.ab").read_bytes()
    body = zlib.decompress(data[data.index(b"none\n") + 5:])
    raw = b"ANDROID BACKUP\n5\n0\nnone\n" + body
    tree = scan(tmp_path, raw)
    got = {n.path.rsplit("/", 1)[-1] for n in tree.nodes if n.kind == "file"}
    assert "base.apk" in got


def test_truncated_stream_warns_and_keeps_partial(tmp_path):
    data = (FIX / "acme.ab").read_bytes()
    tree = scan(tmp_path, data[: len(data) // 2])
    root = tree.nodes[0]
    assert any("truncated" in w or "damaged" in w for w in root.meta.get("warnings", []))


def test_corrupt_zlib_does_not_crash(tmp_path):
    data = bytearray((FIX / "acme.ab").read_bytes())
    for i in range(60, len(data), 997):
        data[i] ^= 0xFF
    scan(tmp_path, bytes(data))


def test_bad_headers_not_matched():
    for bad in (b"ANDROID BACKUP\n9x\n1\nnone\nxx", b"ANDROID BACKUP\n1\n2\nnone\nxx", b"ANDROID BACKUP\n1\n1\n",
                b"ANDROID BACKUP\n1\n1\nAES-256\nzz\nzz\n10\nzz\nzz\n", b"ANDROID BACKUP\n"):
        assert ab.parse_header(bad) is None, bad


def test_zlib_bomb_stops_at_budget(tmp_path):
    bomb = zlib.compress(bytes(200 << 20), 9)
    p = tmp_path / "bomb.ab"
    p.write_bytes(b"ANDROID BACKUP\n1\n1\nnone\n" + bomb)
    lim = Limits(max_container_bytes=1 << 20, ratio_floor_bytes=1 << 20)
    ctx = ExtractContext(BlobStore(tmp_path / "blobs"), lim, tmp_path, source_length=p.stat().st_size)
    h = ab.AndroidBackup()
    with open(p, "rb") as f:
        m = h.probe(f, 0, p.stat().st_size)
    m.info["src_name"] = "bomb.ab"
    try:
        h.extract(p, 0, None, ctx, m)
    except Exception as e:  # noqa: BLE001
        assert "budget" in str(e) or "exceed" in str(e)
    else:
        raise AssertionError("budget not enforced")


def test_random_blob_is_not_android_backup(tmp_path):
    import random
    r = random.Random(1)
    blob = bytes(r.getrandbits(8) for _ in range(5000))
    tree = scan(tmp_path, blob)
    assert tree.nodes[0].fmt != "android-backup"
