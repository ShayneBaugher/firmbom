"""7-Zip BCJ2: the four-stream decoder against a test encoder and against real archives (libarchive's fixtures:
every coder combination must give the same bytes as the plain BCJ archive of the same file), plus hostile input."""

from __future__ import annotations

import hashlib
import random
from pathlib import Path

import pytest

from firmbom.extract.base import LimitExceeded
from firmbom.extract.bcj2 import Bcj2Error, bcj2_decode
from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "sevenzip_bcj2"


class _RcEnc:
    def __init__(self):
        self.low, self.range, self.cache, self.csize, self.out = 0, 0xFFFFFFFF, 0, 1, bytearray()
        self.probs = [1024] * 258

    def _shift(self):
        if self.low < 0xFF000000 or self.low >= (1 << 32):
            carry = self.low >> 32
            c = self.cache
            while True:
                self.out.append((c + carry) & 0xFF)
                c = 0xFF
                self.csize -= 1
                if not self.csize:
                    break
            self.cache = (self.low >> 24) & 0xFF
        self.csize += 1
        self.low = (self.low & 0x00FFFFFF) << 8

    def bit(self, idx: int, b: int):
        p = self.probs[idx]
        bound = (self.range >> 11) * p
        if b == 0:
            self.range = bound
            self.probs[idx] = p + ((2048 - p) >> 5)
        else:
            self.low += bound
            self.range -= bound
            self.probs[idx] = p - (p >> 5)
        while self.range < (1 << 24):
            self.range = (self.range << 8) & 0xFFFFFFFF
            self._shift()

    def finish(self) -> bytes:
        for _ in range(5):
            self._shift()
        return bytes(self.out)


def bcj2_encode(data: bytes, rng: random.Random):
    main, call, jump = bytearray(), bytearray(), bytearray()
    rc = _RcEnc()
    n = len(data)
    i = 0
    prev = 0
    while i < n:
        b = data[i]
        main.append(b)
        if not (b in (0xE8, 0xE9) or (b & 0xF0 == 0x80 and prev == 0x0F)):
            prev = b
            i += 1
            continue
        if i == n - 1:  # the decoder stops at the last byte without reading a flag
            break
        idx = prev if b == 0xE8 else 256 if b == 0xE9 else 257
        if i + 5 <= n and rng.random() < 0.6:
            rc.bit(idx, 1)
            rel = int.from_bytes(data[i + 1:i + 5], "little")
            absval = ((rel + i + 5) & 0xFFFFFFFF).to_bytes(4, "big")
            (call if b == 0xE8 else jump).extend(absval)
            prev = data[i + 4]
            i += 5
        else:
            rc.bit(idx, 0)
            prev = b
            i += 1
    return bytes(main), bytes(call), bytes(jump), rc.finish()


def _code(seed: int, n: int) -> bytes:
    r = random.Random(seed)
    out = bytearray()
    while len(out) < n:
        k = r.random()
        if k < 0.3:
            out += bytes([r.choice((0xE8, 0xE9))]) + r.randrange(1 << 32).to_bytes(4, "little")
        elif k < 0.4:
            out += b"\x0f" + bytes([0x80 + r.randrange(16)]) + r.randrange(1 << 32).to_bytes(4, "little")
        elif k < 0.45:
            out += b"\x0f\x0f\x85"  # 0f 0f 85: prev context 0f in front of an 8x
        else:
            out += bytes(r.randrange(256) for _ in range(r.randrange(1, 12)))
    return bytes(out[:n])


@pytest.mark.parametrize("seed", range(8))
def test_roundtrip_against_encoder(seed):
    data = _code(seed, 3000 + 700 * seed)
    streams = bcj2_encode(data, random.Random(seed))
    assert bcj2_decode(*streams, len(data)) == data


def test_edge_sizes():
    for n in (1, 2, 4, 5, 6, 9):
        for seed in range(6):
            data = _code(100 + seed, n)
            assert bcj2_decode(*bcj2_encode(data, random.Random(seed)), n) == data


def test_hostile_streams_raise_or_return_never_hang():
    data = _code(5, 4000)
    main, call, jump, rc = bcj2_encode(data, random.Random(5))
    r = random.Random(1)
    for _ in range(200):
        m, c, j, k = bytearray(main), bytearray(call), bytearray(jump), bytearray(rc)
        s = r.choice((m, c, j, k))
        if s:
            s[r.randrange(len(s))] ^= 1 << r.randrange(8)
        cut = r.choice((0, 0, 1, 2))
        parts = [bytes(m), bytes(c), bytes(j), bytes(k)]
        if cut:
            idx = r.randrange(4)
            parts[idx] = parts[idx][:r.randrange(len(parts[idx]) + 1)]
        try:
            out = bcj2_decode(*parts, len(data))
            assert len(out) == len(data)
        except Bcj2Error:
            pass
    with pytest.raises(Bcj2Error):
        bcj2_decode(main, call, jump, b"\x00\x00", len(data))
    with pytest.raises(Bcj2Error):
        bcj2_decode(main, call, jump, rc, len(data) + 100000)  # main stream too short for the claimed size


def _scan(tmp_path: Path, p: Path):
    return Extractor(tmp_path / "w").scan(p)


def test_real_archives_match_the_plain_bcj_archive(tmp_path):
    ref = _scan(tmp_path / "ref", FIX / "bcj_lzma1.7z")
    want = [n for n in ref.nodes if n.path.endswith("/x86exe")][0].sha256
    for name in ("bcj2_lzma1_2", "bcj2_lzma2_1", "bcj2_deflate", "bcj2_bzip2", "bcj2_copy_1"):
        t = _scan(tmp_path / name, FIX / f"{name}.7z")
        files = [n for n in t.nodes if n.path.endswith("/x86exe")]
        assert files and files[0].sha256 == want and files[0].size == 27328, name
        assert not t.nodes[0].meta.get("warnings"), name
    assert hashlib.sha256(b"").hexdigest() != want


def test_damaged_bcj2_archives_are_reported_not_fatal(tmp_path):
    raw = (FIX / "bcj2_lzma1_2.7z").read_bytes()
    r = random.Random(11)
    for k in range(30):
        b = bytearray(raw)
        if k % 3 == 0:
            b = b[:r.randrange(40, len(b))]
        else:
            for _ in range(3):
                b[r.randrange(32, len(b) - 120)] = r.randrange(256)  # inside the packed streams
        p = tmp_path / f"d{k}.7z"
        p.write_bytes(bytes(b))
        try:
            _scan(tmp_path / f"o{k}", p)
        except LimitExceeded:
            pass
