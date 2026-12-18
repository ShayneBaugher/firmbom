"""Cabinet LZX: mutated streams end in LzxError or output, never an endless loop (a match that overruns its block)."""
from __future__ import annotations

import random
import struct
import threading
from pathlib import Path

from firmbom.extract import lzx

CAB = Path(__file__).parent / "fixtures" / "cab" / "lzx15_text.cab"


def _lzx_stream(cab: bytes) -> tuple[bytes, int]:
    coff_files, = struct.unpack_from("<I", cab, 16)
    cfolders, = struct.unpack_from("<H", cab, 26)
    assert cfolders == 1
    data_off, ndata, comp = struct.unpack_from("<IHH", cab, 36)
    assert comp & 0xF == 3
    pos, parts, total = data_off, [], 0
    for _ in range(ndata):
        _, cb, cu = struct.unpack_from("<IHH", cab, pos)
        parts.append(cab[pos + 8:pos + 8 + cb])
        total += cu
        pos += 8 + cb
    return b"".join(parts), total


def _run(data: bytes, size: int, out: list) -> None:
    try:
        lzx.decompress(data, 15, size)
        out.append("ok")
    except lzx.LzxError:
        out.append("error")
    except Exception as ex:  # noqa: BLE001
        out.append(f"other {type(ex).__name__}")


def test_mutated_lzx_streams_terminate():
    data, size = _lzx_stream(CAB.read_bytes())
    rng = random.Random(7)
    for i in range(150):
        m = bytearray(data)
        for _ in range(1 + i % 4):
            m[rng.randrange(len(m))] = rng.randrange(256)
        out: list[str] = []
        t = threading.Thread(target=_run, args=(bytes(m), size, out), daemon=True)
        t.start()
        t.join(20)
        assert not t.is_alive(), f"mutation {i} did not terminate"
        assert out and not out[0].startswith("other"), out