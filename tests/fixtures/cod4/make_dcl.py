"""PKWARE DCL ("implode", zip method 10) test encoder and the inputs of the committed DCL fixtures.

``python3 make_dcl.py OUTDIR`` writes ``in_*.bin`` (the inputs) and ``enc_<name>_<mode>.bin`` for this encoder's output
in binary (0) and ASCII (1) literal mode. The committed ``dcl_*.bin`` fixtures were written by StormLib's pklib (see
README.md); ``enc_*`` streams are checked with zlib's ``contrib/blast`` decoder.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))
from firmbom.extract.codecs import dcl as D  # noqa: E402
from make_xca import text  # noqa: E402


def inputs() -> dict[str, bytes]:
    import random

    r = random.Random(11)
    return {"small": text(700, 1), "mid": text(2000, 2), "big": text(30000, 3),
            "runs": b"A" * 3000 + text(500, 4) + bytes(range(256)) * 8 + b"\0" * 9000 + b"xy" * 700,
            "rand": bytes(r.getrandbits(8) for _ in range(5000))}


def _codes(table: dict) -> dict[int, tuple[int, int]]:
    return {sym: key for key, sym in table.items()}  # symbol -> (length, code)


def encode(data: bytes, ascii_mode: bool, dict_bits: int) -> bytes:
    lit_c, len_c, dist_c = _codes(D.LIT_TABLE), _codes(D.LEN_TABLE), _codes(D.DIST_TABLE)
    out = bytearray([1 if ascii_mode else 0, dict_bits])
    acc = nacc = 0

    def put(value: int, k: int) -> None:
        nonlocal acc, nacc
        acc |= value << nacc
        nacc += k
        while nacc >= 8:
            out.append(acc & 255)
            acc >>= 8
            nacc -= 8

    def put_huff(code: tuple[int, int]) -> None:
        ln, c = code
        for i in range(ln - 1, -1, -1):
            put(((c >> i) & 1) ^ 1, 1)

    def put_len(length: int) -> None:
        for sym in range(15, -1, -1):
            if D.BASE[sym] <= length < D.BASE[sym] + (1 << D.EXTRA[sym]):
                put_huff(len_c[sym])
                put(length - D.BASE[sym], D.EXTRA[sym])
                return
        raise ValueError(length)

    window = 1 << (dict_bits + 6)
    heads: dict[bytes, int] = {}
    i = 0
    while i < len(data):
        key = data[i:i + 2]
        j = heads.get(key, -1)
        heads[key] = i
        n = 0
        if j >= 0 and 0 < i - j <= window:
            while i + n < len(data) and data[j + n] == data[i + n] and n < 518:
                n += 1
        if n == 2 and i - j > 256:
            n = 0
        if n >= 2:
            put(1, 1)
            put_len(n)
            low = 2 if n == 2 else dict_bits
            put_huff(dist_c[(i - j - 1) >> low])
            put((i - j - 1) & ((1 << low) - 1), low)
            i += n
        else:
            put(0, 1)
            if ascii_mode:
                put_huff(lit_c[data[i]])
            else:
                put(data[i], 8)
            i += 1
    put(1, 1)
    put_len(519)
    if nacc:
        put(0, 8 - nacc)
    return bytes(out)


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, data in inputs().items():
        (out / f"in_{name}.bin").write_bytes(data)
        bits = 4 if len(data) < 0x600 else 5 if len(data) < 0xC00 else 6
        for mode in (0, 1):
            (out / f"enc_{name}_{mode}.bin").write_bytes(encode(data, bool(mode), bits))
