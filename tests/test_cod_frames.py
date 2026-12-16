"""zstd and LZ4 frame streams: reference files, skippable frames, trailing bytes, dictionaries, damage."""

from __future__ import annotations

import struct

from test_cod_support import FIX, payload, root_warnings, scan_bytes, sha, shas

P = sha(payload())


def rd(name: str) -> bytes:
    return (FIX / name).read_bytes()


def skip(magic: int, body: bytes) -> bytes:
    return struct.pack("<II", magic, len(body)) + body


def test_zstd_reference_files(tmp_path):
    for name in ("p.zst", "p_multi.zst", "p_blocks.zst"):
        tree = scan_bytes(tmp_path, name, rd(name))
        assert tree.nodes[0].fmt == "zstd", name
        assert P in shas(tree), name


def test_lz4_reference_files(tmp_path):
    for name in ("p.lz4", "p_nosum.lz4", "p_blocksum.lz4", "p_multi.lz4"):
        tree = scan_bytes(tmp_path, name, rd(name))
        assert tree.nodes[0].fmt == "lz4", name
        assert P in shas(tree), name
    tree = scan_bytes(tmp_path, "big.lz4", rd("big_b4.lz4"))
    assert sha(payload() * 12) in shas(tree)
    tree = scan_bytes(tmp_path, "leg.lz4", rd("p_legacy.lz4"))
    assert tree.nodes[0].fmt == "lz4-legacy" and P in shas(tree)


def test_skippable_frames_before_between_and_after(tmp_path):
    for kind, ext, magic in (("zst", "p.zst", 0x184D2A50), ("lz4", "p.lz4", 0x184D2A5F)):
        d = rd(ext)
        for label, blob in (("pre", skip(magic, b"meta") + d), ("post", d + skip(magic, b"x" * 50)),
                            ("mid", d + skip(magic, b"mm") + d)):
            sub = tmp_path / f"{kind}{label}"
            sub.mkdir()
            tree = scan_bytes(sub, f"s.{kind}", blob)
            assert tree.nodes[0].fmt == ("zstd" if kind == "zst" else "lz4"), (kind, label)
            got = shas(tree)
            assert (sha(payload() * 2) if label == "mid" else P) in got, (kind, label)


def test_trailing_bytes_are_reported_and_not_decoded(tmp_path):
    for ext, fmt in (("p.zst", "zstd"), ("p.lz4", "lz4")):
        for tail in (bytes(30), b"garbage garbage"):
            sub = tmp_path / (ext + str(len(tail)))
            sub.mkdir()
            tree = scan_bytes(sub, "t." + ext.split(".")[1], rd(ext) + tail)
            assert tree.nodes[0].fmt == fmt and P in shas(tree)
            assert any("after the last" in w for w in root_warnings(tree))


def test_dictionary_frame_is_named_not_decoded(tmp_path):
    tree = scan_bytes(tmp_path, "d.zst", rd("p_dict.zst"))
    assert tree.nodes[0].fmt == "zstd"
    assert P not in shas(tree)
    assert any("dictionary" in w for w in root_warnings(tree))


def test_truncated_and_corrupt_never_crash(tmp_path):
    for ext in ("p.zst", "p.lz4"):
        d = rd(ext)
        for cut in (5, 12, len(d) // 2, len(d) - 30, len(d) - 3):
            sub = tmp_path / f"{ext}{cut}"
            sub.mkdir()
            tree = scan_bytes(sub, "t." + ext.split(".")[1], d[:cut])
            if cut == len(d) - 3:  # only the checksum is cut: the data is whole, unverified, and says so
                assert any("cut short" in w or "damaged" in w for w in root_warnings(tree)), ext
            else:
                assert P not in shas(tree), (ext, cut)
        bad = bytearray(d)
        bad[len(d) // 2] ^= 0x55
        sub = tmp_path / (ext + "bad")
        sub.mkdir()
        tree = scan_bytes(sub, "t." + ext.split(".")[1], bytes(bad))
        assert P not in shas(tree)


def test_lz4_descriptor_checksum_is_checked(tmp_path):
    d = bytearray(rd("p.lz4"))
    d[6] ^= 0xFF  # the descriptor checksum byte (no content size, no dictionary id)
    assert scan_bytes(tmp_path, "h.lz4", bytes(d)).nodes[0].fmt != "lz4"


def test_noise_with_a_magic_is_not_a_frame(tmp_path):
    import hashlib

    noise = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(80))
    for magic in (b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18", b"\x50\x2a\x4d\x18"):
        sub = tmp_path / magic.hex()
        sub.mkdir()
        assert scan_bytes(sub, "n.bin", magic + noise).nodes[0].fmt in (None, "data", "text")
