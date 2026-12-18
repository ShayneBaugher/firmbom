"""Round 10, u10/engine: the per-file cost of the salvage steps on small files, with the same results."""

from __future__ import annotations

import io
import random
import zipfile
from pathlib import Path

from firmbom.extract import unmask
from firmbom.extract.engine import Extractor
from firmbom.extract.salvage import steps, transform as tf


def _zip() -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_STORED) as z:
        z.writestr("a.txt", "hello world\n" * 40)
        z.writestr("b.txt", "second member\n" * 20)
    return b.getvalue()


def _scan(tmp_path: Path, data: bytes, name: str = "fw.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(p)


def _old_xor_candidates(sample: bytes, cribs: list[bytes]) -> list[bytes]:
    out: list[bytes] = []
    for p in range(1, unmask.CRIB_MAX_PERIOD + 1):
        for magic in cribs:
            if len(magic) < p + 2 or len(sample) < len(magic):
                continue
            key = bytes(sample[j] ^ magic[j] for j in range(p))
            if any(key) and key not in out and all(sample[j] ^ key[j % p] == magic[j] for j in range(p, len(magic))):
                out.append(key)
    for key in unmask.pad_keys(sample):
        if key not in out:
            out.append(key)
    return out


def test_xor_candidates_equal_the_unshortcut_version():
    rnd = random.Random(5)
    cribs = [b"PK\x03\x04", b"\x7fELF", b"hsqs", b"\x1f\x8b\x08\x00", b"UBI#", b"\xfd7zXZ\x00"]
    for _ in range(300):
        sample = rnd.randbytes(rnd.randint(8, 300))
        assert unmask.xor_candidates(sample, cribs) == _old_xor_candidates(sample, cribs)
    for magic in cribs:  # a file that really is a crib under a key of 1-5 bytes
        for n in range(1, 6):
            key = rnd.randbytes(n)
            body = magic + rnd.randbytes(100)
            sample = unmask.xor_bytes(body, key, 0)
            assert unmask.xor_candidates(sample, cribs) == _old_xor_candidates(sample, cribs)
            if n <= 2 and any(key):  # a 4-byte crib confirms a key of up to two bytes
                assert key in unmask.xor_candidates(sample, cribs)


def test_a_small_transformed_image_is_found_without_a_rejected_write(tmp_path: Path, monkeypatch):
    writes: list[int] = []
    real = tf.write

    def counting(src, dst, t):
        writes.append(1)
        return real(src, dst, t)

    monkeypatch.setattr(tf, "write", counting)
    z = _zip()
    assert len(z) < steps.SAMPLE
    tree = _scan(tmp_path, tf.swap(z, 2))
    meta = next(n.meta["transform"] for n in tree.nodes if "transform" in n.meta)
    assert meta["kind"] == "byteswap" and meta["validated"]["format"] == "zip"
    assert sum(writes) == 1  # the accepted attempt only
    names = {n.path.rsplit("/", 1)[-1] for n in tree.nodes}
    assert "a.txt" in names and "b.txt" in names


def test_a_small_blob_nothing_explains_writes_nothing(tmp_path: Path, monkeypatch):
    writes: list[int] = []
    monkeypatch.setattr(tf, "write", lambda *a: writes.append(1) or 0)
    monkeypatch.setattr(tf, "write_interleaved", lambda *a: writes.append(1) or 0)
    _scan(tmp_path, random.Random(3).randbytes(3000))
    assert writes == []


def test_a_small_text_file_is_not_searched(tmp_path: Path, monkeypatch):
    calls: list[int] = []
    real = steps.hits
    monkeypatch.setattr(steps, "hits", lambda e, b: calls.append(1) or real(e, b))
    text = b"line of a configuration file\n" * 60
    assert steps.text_only(text)
    _scan(tmp_path, text, "conf.txt")
    assert calls == []
    assert not steps.text_only(text + b"\x00") and not steps.text_only(b"")
    assert not steps.text_only(b"a" * (steps.TEXT_MAX + 1))


def _tar(members: dict[str, bytes]) -> bytes:
    import tarfile
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for name, data in members.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return b.getvalue()


def test_the_decode_cap_on_small_files_is_one_counted_entry(tmp_path: Path, monkeypatch):
    from firmbom.extract.salvage import streams
    monkeypatch.setattr(streams, "ATTEMPTS", 1)
    monkeypatch.setattr(streams, "deflate_candidates", lambda buf, size: [0, 1, 2])
    rnd = random.Random(9)
    members = {f"t{i}.bin": rnd.randbytes(3000) for i in range(3)}
    members["big.bin"] = rnd.randbytes(60_000)
    tree = _scan(tmp_path, _tar(members), "set.tar").stats
    small = [s for s in tree.limits_hit if "small file" in s]
    assert len(small) == 1 and "on 3 small file(s)" in small[0] and "t0.bin" in small[0]
    assert any("big.bin: stream search stopped after 1 decodes" in s for s in tree.limits_hit)


def test_a_small_text_file_with_a_stream_behind_it_is_still_searched(tmp_path: Path):
    import zlib
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    stream = co.compress(bytes(range(256)) * 2) + co.flush()
    assert not steps.text_only(b"x" * 10 + stream)


def _raw5(data: bytes, dict_size: int = 1 << 20) -> bytes:
    import lzma
    import struct
    flt = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": 3, "lp": 0, "pb": 2}]
    return bytes([0x5D]) + struct.pack("<I", dict_size) + lzma.compress(data, format=lzma.FORMAT_RAW, filters=flt)


FIX = Path(__file__).parent / "fixtures" / "salvage"
SQ_FILES = {
    "f6bfc387eb7b9e5733babc983500c0b57e9aca2c7bda77ce0a88e57f6e0080b5",
    "449e436143ea6b7bdc4520f8f185876f187a5c98463c9c2421e2739ecd6cc290",
}


def test_a_long_lzma_guess_with_no_known_format_stops_at_the_stage(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(steps, "STAGE_FLOOR", 4096)
    monkeypatch.setattr(steps, "STAGE_RATIO", 0)
    rnd = random.Random(4)
    words = b" ".join(rnd.choice([b"acme", b"anvil", b"rocket"]) + b"%d" % rnd.randrange(1000) for _ in range(6000))
    tree = _scan(tmp_path, _raw5(words))
    assert len(tree.nodes) == 1
    att = tree.nodes[0].meta["stream_attempts"][0]
    assert att["result"] == "decoded, unconfirmed" and att["output_bytes"] <= 4097 and "stopped_at" in att


def test_a_long_lzma_stream_that_holds_a_format_is_still_decoded_to_the_end(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(steps, "STAGE_FLOOR", 4096)
    monkeypatch.setattr(steps, "STAGE_RATIO", 0)
    img = (FIX / "squashfs_small.img").read_bytes()
    tree = _scan(tmp_path, _raw5(img))
    assert SQ_FILES <= {n.sha256 for n in tree.nodes if n.sha256}
    meta = next(n.meta["stream"] for n in tree.nodes if "stream" in n.meta)
    assert meta["output_bytes"] == len(img)