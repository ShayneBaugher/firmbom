"""Synology signed .pat packages and the tar-format .pat of older DSM releases. Every input is invented (Acme) and
built here; nothing is read from the corpus. The payload is pseudo-random bytes from a hash chain, so the test is
deterministic and the payload really is high-entropy."""

from __future__ import annotations

import hashlib
import io
import struct
import tarfile
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.synology_pat import MAX_HEADER, SynologyPat, parse_header
from firmbom.scan import scan

HLEN = 0x0900  # a 2304-byte header; the MessagePack body is shorter and zero-padded, as in the samples


def _bin(b: bytes) -> bytes:
    assert len(b) < 256
    return b"\xc4" + bytes([len(b)]) + b


def _header_body(entries: list[tuple[int, bytes]], pad_to: int) -> bytes:
    """The MessagePack body: [bin32 digest, [[uint size, bin32 digest], ...], empty bin, empty array, 0]."""
    digest = hashlib.sha256(b"acme header").digest()
    pairs = b"\xdd" + struct.pack(">I", len(entries))
    pairs += b"".join(b"\x92" + b"\xce" + struct.pack(">I", s) + _bin(d) for s, d in entries)
    body = b"\x95" + _bin(digest) + pairs + b"\xc4\x00" + b"\x90" + b"\x00"
    assert len(body) <= pad_to
    return body + b"\x00" * (pad_to - len(body))


def _pat(entry_sizes: list[int], seed: bytes = b"acme") -> bytes:
    entries = [(n, hashlib.sha256(bytes([i])).digest()) for i, n in enumerate(entry_sizes)]
    prefix = b"\x85\xad\xbe\xef" + struct.pack("<I", HLEN)
    total = sum(entry_sizes)
    payload = bytearray()
    block = seed
    while len(payload) < total:
        block = hashlib.sha256(block).digest()
        payload += block
    trailer = hashlib.sha256(b"trailer").digest() * 2  # 64 bytes after the payload, as in the samples
    return prefix + _header_body(entries, HLEN) + bytes(payload[:total]) + trailer


def test_header_parse_reports_entry_sizes_and_structure_only():
    info = parse_header(_pat([1000, 2000, 3000]))
    assert info is not None
    assert info["header_len"] == HLEN
    assert [s for s, _ in info["entries"]] == [1000, 2000, 3000]
    assert info["payload_bytes"] == 6000


def test_probe_claims_the_rest_of_the_file_so_the_payload_is_not_carved():
    data = _pat([4096, 8192])
    m = SynologyPat().probe(io.BytesIO(data), 0, len(data))
    assert m is not None and m.offset == 0 and m.length == len(data)
    assert m.info["entries"] == 2


def test_scan_reports_the_encrypted_payload_with_the_encrypted_reason(tmp_path: Path):
    data = _pat([65536, 131072, 40000])
    p = tmp_path / "acme-dsm-7.2.pat"
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    pat = [i for i in r.images if i["format"] == "synology-pat"]
    assert len(pat) == 1, [i["format"] for i in r.images]
    warnings = " ".join(pat[0]["warnings"])
    assert "encrypted" in warnings and "3 entries" in warnings
    assert pat[0]["status"] == "partial"
    # the payload is not carved: no node is carved out of it and no budget was hit
    assert not r.tree.stats.limits_hit
    assert not [n for n in r.tree.nodes if n.meta.get("carved_from")]
    assert r.info["scan_status"] == "partial"


def test_header_facts_are_recorded_on_the_node(tmp_path: Path):
    p = tmp_path / "acme.pat"
    p.write_bytes(_pat([100, 200]))
    tree = Extractor(tmp_path / "w").scan(p)
    node = next(n for n in tree.nodes if n.fmt == "synology-pat")
    info = node.meta["format_info"]
    assert info["entries"] == 2 and info["entry_sizes"] == [100, 200]
    assert info["payload"] == "encrypted"
    assert info["entry_names"].startswith("not present")


def test_tar_format_pat_is_still_unpacked(tmp_path: Path):
    src = tmp_path / "src"
    (src / "etc").mkdir(parents=True)
    (src / "etc" / "acme.conf").write_bytes(b"name=acme\n")
    p = tmp_path / "acme-dsm-5.2.pat"
    with tarfile.open(p, "w") as tf:
        tf.add(src / "etc", arcname="etc")
    tree = Extractor(tmp_path / "w").scan(p)
    paths = {n.path for n in tree.nodes}
    assert any(x.endswith("etc/acme.conf") for x in paths), sorted(paths)
    assert not any(n.fmt == "synology-pat" for n in tree.nodes)


def test_malformed_headers_are_not_claimed():
    good = _pat([10, 20])
    h = SynologyPat()
    # a header length that runs past the file
    bad_len = good[:4] + struct.pack("<I", 0x0FFFFFF0) + good[8:]
    assert h.probe(io.BytesIO(bad_len), 0, len(bad_len)) is None
    # a header length above the format's maximum
    assert parse_header(good[:4] + struct.pack("<I", MAX_HEADER + 1) + good[8:]) is None
    # the magic tail is wrong
    assert parse_header(b"\x85\xad\xbe\xee" + good[4:]) is None
    # a MessagePack body that is not the array of pairs
    junk = b"\x85\xad\xbe\xef" + struct.pack("<I", 64) + b"\x91\x01" + b"\x00" * 200
    assert parse_header(junk) is None
    # truncated inside the header
    assert h.probe(io.BytesIO(good[:200]), 0, 200) is None


def test_scan_is_deterministic(tmp_path: Path):
    p = tmp_path / "acme.pat"
    p.write_bytes(_pat([700, 900, 1100]))

    def records(work: str) -> list:
        tree = Extractor(tmp_path / work).scan(p)
        return [(n.path, n.fmt, n.size, n.sha256) for n in tree.nodes]

    assert records("a") == records("b")
