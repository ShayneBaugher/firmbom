"""LZ4 files that mix legacy-format streams and frame-format streams, read as one stream.

``lz4 -d`` accepts any sequence of legacy streams (magic ``0x184C2102``, then ``[u32 compressed size][block]`` pairs, each block
the compression of up to 8 MiB), frames (magic ``0x184D2204``) and skippable frames, and writes their output joined
(https://github.com/lz4/lz4/blob/dev/doc/lz4_Frame_format.md, "Legacy frame" and "Skippable frames"). The round-1 handlers each
take one kind (``lz4-legacy`` stops at the first frame, ``lz4`` refuses a file that starts with a legacy stream), so a file
with both was carved as two members with a gap warning. This handler takes a file that holds at least one legacy stream
and at least one frame, walks the chain with the lengths the streams state, and decodes every element: legacy blocks with
``lz4.block``, frames with the round-1 frame decoder (which checks the checksums the frame carries).
"""

from __future__ import annotations

import io
import os
import struct
from typing import Iterator

from ..base import ExtractContext, Handler, read_at
from .cod_frames import LZ4_MAGIC, SKIP_HI, SKIP_LO, Lz4Frame, _lz4_frame
from .cod_stream import GenReader
from .compression import _out_name

LEGACY_MAGIC = 0x184C2102
LEGACY_BLOCK_MAX = (8 << 20) + 0x10000  # compressed size bound of an 8 MiB block
MAX_ELEMENTS = 1 << 20


def walk(f, offset: int, end: int) -> Iterator[tuple]:
    """Elements of the chain: ``("legacy", start, stop)`` (stop None when the file ends inside a block), ``("frame", Frame)``
    and ``("skip", start, stop)``. Stops at the first byte that starts none of them or at a legacy block whose size is absurd."""
    pos = offset
    for _ in range(MAX_ELEMENTS):
        if pos + 4 > end:
            return
        magic = struct.unpack("<I", read_at(f, pos, 4))[0]
        if magic == LEGACY_MAGIC:
            cur = pos + 4
            while True:
                if cur == end:
                    break
                w = read_at(f, cur, 4)
                if len(w) < 4:
                    yield ("legacy", pos, None)
                    return
                n = struct.unpack("<I", w)[0]
                if n in (LEGACY_MAGIC, LZ4_MAGIC) or SKIP_LO <= n <= SKIP_HI:
                    break
                if n == 0 or n > LEGACY_BLOCK_MAX:
                    return
                cur += 4 + n
                if cur > end:
                    yield ("legacy", pos, None)
                    return
            if cur == pos + 4:  # a magic with no block
                return
            yield ("legacy", pos, cur)
            pos = cur
        elif magic == LZ4_MAGIC:
            fr = _lz4_frame(f, pos, end)
            if fr is None:
                return
            yield ("frame", fr)
            if fr.length is None:
                return
            pos += fr.length
        elif SKIP_LO <= magic <= SKIP_HI:
            sz = read_at(f, pos + 4, 4)
            if len(sz) < 4 or pos + 8 + struct.unpack("<I", sz)[0] > end:
                return
            stop = pos + 8 + struct.unpack("<I", sz)[0]
            yield ("skip", pos, stop)
            pos = stop
        else:
            return


class Lz4Mixed(Handler):
    name = "lz4-mixed"
    uses_source_name = True
    priority = 61  # above lz4 (60) and lz4-legacy (55): this one wants both kinds in the file
    magics = [(0, struct.pack("<I", LEGACY_MAGIC)), (0, struct.pack("<I", LZ4_MAGIC))]

    def _elements(self, f, offset, size):
        return list(walk(f, offset, size))

    def probe(self, f, offset, size):
        try:
            import lz4.block  # noqa: F401
            import lz4.frame  # noqa: F401
        except ImportError:
            return None
        kinds = set()
        for el in walk(f, offset, size):
            kinds.add(el[0])
            if "legacy" in kinds and "frame" in kinds:
                break
        if not {"legacy", "frame"} <= kinds:
            return None
        return self.match(offset, None)

    def measure(self, f, offset, size):
        stop = offset
        for el in walk(f, offset, size):
            end = el[1].pos + el[1].length if el[0] == "frame" and el[1].length is not None else el[2] if el[0] != "frame" else None
            if end is None:
                return None
            stop = end
        return stop - offset or None

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        import lz4.block

        end = os.path.getsize(src) if length is None else offset + length
        state = {"end": offset, "why": ""}
        frame_decoder = Lz4Frame()

        def gen(f) -> Iterator[bytes]:
            for el in walk(f, offset, end):
                ctx.check()
                if el[0] == "skip":
                    state["end"] = el[2]
                elif el[0] == "legacy":
                    if el[2] is None:
                        state["why"] = "a legacy stream is cut short"
                        return
                    f.seek(el[1] + 4)
                    cur = el[1] + 4
                    while cur < el[2]:
                        ctx.check()
                        n = struct.unpack("<I", f.read(4))[0]
                        try:
                            yield lz4.block.decompress(f.read(n), uncompressed_size=8 << 20)
                        except Exception as e:  # noqa: BLE001 - the block decoder's own errors
                            state["why"] = f"a legacy block is damaged: {e}"
                            return
                        cur += 4 + n
                        state["end"] = cur
                else:
                    fr = el[1]
                    if fr.dict_id:
                        state["why"] = f"a frame needs dictionary {fr.dict_id}, which the file does not hold"
                        return
                    if fr.length is None:
                        state["why"] = "a frame is cut short"
                        return
                    try:
                        yield from frame_decoder._decoder(f, fr, ctx)
                    except Exception as e:  # noqa: BLE001
                        state["why"] = f"a frame is damaged: {e}"
                        return
                    state["end"] = fr.pos + fr.length

        with open(src, "rb") as f:
            ctx.add_file(_out_name(m, (".lz4",)), io.BufferedReader(GenReader(gen(f)), 1 << 20))
        if state["why"]:
            ctx.warn(f"lz4 mixed stream: {state['why']}")
        ctx.consumed = state["end"] - offset
        tail = end - state["end"]
        if tail > 0 and not state["why"]:
            ctx.warn(f"{tail} bytes after the last lz4 stream are not a stream and were not decoded")


HANDLERS = [Lz4Mixed]
