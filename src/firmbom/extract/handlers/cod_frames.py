"""Zstandard and LZ4 frame streams: a file is a run of frames, some of them skippable, possibly followed by bytes that
are not a frame.

Layouts: RFC 8878 (zstd frames: header descriptor, window, dictionary id, content size, blocks, optional XXH64 checksum;
skippable frames ``0x184D2A5x``) and the LZ4 Frame Format 1.6.x (https://github.com/lz4/lz4/blob/dev/doc/lz4_Frame_format.md:
descriptor, blocks with an optional checksum, EndMark, optional content checksum; skippable frames ``0x184D2A5x``).

The frame lengths are found by walking the block headers, without decoding, so each frame is handed to the decoder on
its own (bounded streaming, ``zstandard`` / ``lz4.frame``), whatever follows it. The decoders check the content and block
checksums the frames carry. A frame that names a dictionary (the container does not hold it) is reported as needing one
and not decoded. Bytes after the last frame are reported and not decoded; a frame that fails to decode ends the output
there with a warning.
"""

from __future__ import annotations

import io
import os
import struct
from pathlib import Path
from typing import Iterator

from ..base import ExtractContext, Handler, NotThisFormat, Window, read_at
from ..codecs import CodecError, zstd_patch
from . import cod15_zstddict as zstddict
from .cod_stream import OUT_STEP, GenReader
from .compression import PROBE_IN, PROBE_OUT, ZSTD_MAX_WINDOW, _out_name

ZSTD_MAGIC = 0xFD2FB528
LZ4_MAGIC = 0x184D2204
SKIP_LO, SKIP_HI = 0x184D2A50, 0x184D2A5F
ZSTD_BLOCK_MAX = 128 << 10
LZ4_BLOCK_MAX = 4 << 20
LZ4_PROBE = 1 << 20  # a frame's first block is decoded in the probe when it fits this much input
MAX_FRAMES = 1 << 24
ZSTD_PATCH_MAX_FRAME = 256 << 20  # a frame longer than this is not tested for wanting a reference
ZSTD_PATCH_TRIES = 16  # files beside the input tried as the reference of a patch-from frame


def xxh32(data: bytes, seed: int = 0) -> int:
    """XXH32 (the LZ4 frame descriptor's checksum byte is its second byte)."""
    p1, p2, p3, p4, p5 = 2654435761, 2246822519, 3266489917, 668265263, 374761393
    m = 0xFFFFFFFF

    def rotl(x: int, r: int) -> int:
        return ((x << r) | (x >> (32 - r))) & m

    n = len(data)
    i = 0
    if n >= 16:
        v = [(seed + p1 + p2) & m, (seed + p2) & m, seed & m, (seed - p1) & m]
        while i + 16 <= n:
            for k in range(4):
                v[k] = (rotl((v[k] + struct.unpack_from("<I", data, i + 4 * k)[0] * p2) & m, 13) * p1) & m
            i += 16
        h = (rotl(v[0], 1) + rotl(v[1], 7) + rotl(v[2], 12) + rotl(v[3], 18)) & m
    else:
        h = (seed + p5) & m
    h = (h + n) & m
    while i + 4 <= n:
        h = (rotl((h + struct.unpack_from("<I", data, i)[0] * p3) & m, 17) * p4) & m
        i += 4
    while i < n:
        h = (rotl((h + data[i] * p5) & m, 11) * p1) & m
        i += 1
    h ^= h >> 15
    h = (h * p2) & m
    h ^= h >> 13
    h = (h * p3) & m
    h ^= h >> 16
    return h


def _by_similarity(names: list[str], own: str) -> list[str]:
    """Candidate reference names, those sharing the longest prefix with the input's name first, then by name."""
    def common(n: str) -> int:
        k = 0
        while k < min(len(n), len(own)) and n[k] == own[k]:
            k += 1
        return k
    return sorted(names, key=lambda n: (-common(n), n))


class Frame:
    """One frame found at ``pos``: kind ("zstd", "lz4" or "skip"), length (None when the file ends inside it)."""

    def __init__(self, kind: str, pos: int, length: int | None, dict_id: int = 0, window: int = 0,
                 content: int | None = None, checksum: bool = False):
        self.kind, self.pos, self.length, self.dict_id, self.window = kind, pos, length, dict_id, window
        self.content, self.checksum = content, checksum  # stated content size (zstd) and whether a content checksum follows


def _zstd_frame(f, pos: int, end: int) -> Frame | None:
    h = read_at(f, pos, 18)
    if len(h) < 6:
        return None
    fhd = h[4]
    if fhd & 0x08:  # reserved bit
        return None
    single = (fhd >> 5) & 1
    p = 5
    window = 0
    if not single:
        wd = h[p]
        p += 1
        base = 1 << (10 + (wd >> 3))
        window = base + (base >> 3) * (wd & 7)
    dsz = (0, 1, 2, 4)[fhd & 3]
    dict_id = int.from_bytes(h[p:p + dsz], "little") if dsz else 0
    p += dsz
    fcs = (1 if single else 0, 2, 4, 8)[fhd >> 6]
    content = int.from_bytes(h[p:p + fcs], "little") if fcs else None
    if fcs == 2 and content is not None:
        content += 256
    p += fcs
    if single:
        window = content or 0
    cur = pos + p
    for _ in range(1 << 30):
        bh = read_at(f, cur, 3)
        if len(bh) < 3:
            return Frame("zstd", pos, None, dict_id, window, content, bool(fhd & 0x04))
        v = bh[0] | bh[1] << 8 | bh[2] << 16
        typ, size = (v >> 1) & 3, v >> 3
        if typ == 3 or size > ZSTD_BLOCK_MAX:
            return None
        cur += 3 + (1 if typ == 1 else size)
        if cur > end:
            return Frame("zstd", pos, None, dict_id, window, content, bool(fhd & 0x04))
        if v & 1:
            break
    else:
        return None
    if fhd & 0x04:  # content checksum
        cur += 4
        if cur > end:
            return Frame("zstd", pos, None, dict_id, window, content, bool(fhd & 0x04))
    return Frame("zstd", pos, cur - pos, dict_id, window, content, bool(fhd & 0x04))


def _lz4_frame(f, pos: int, end: int) -> Frame | None:
    h = read_at(f, pos, 19)
    if len(h) < 7:
        return None
    flg, bd = h[4], h[5]
    if flg >> 6 != 1 or flg & 0x02 or bd & 0x8F or not 4 <= (bd >> 4) & 7 <= 7:
        return None
    p = 6 + (8 if flg & 0x08 else 0)
    dict_id = 0
    if flg & 0x01:
        dict_id = int.from_bytes(h[p:p + 4], "little")
        p += 4
    p += 1  # header checksum: the second byte of the XXH32 of the descriptor (flags to the dictionary id)
    if p > len(h) or (xxh32(h[4:p - 1]) >> 8) & 0xFF != h[p - 1]:
        return None
    block_sum = 4 if flg & 0x10 else 0
    cur = pos + p
    for _ in range(1 << 30):
        bh = read_at(f, cur, 4)
        if len(bh) < 4:
            return Frame("lz4", pos, None, dict_id)
        n = struct.unpack("<I", bh)[0]
        cur += 4
        if n == 0:
            break
        n &= 0x7FFFFFFF
        if n > LZ4_BLOCK_MAX:
            return None
        cur += n + block_sum
        if cur > end:
            return Frame("lz4", pos, None, dict_id)
    else:
        return None
    if flg & 0x04:  # content checksum
        cur += 4
    if cur > end:
        return Frame("lz4", pos, None, dict_id)
    return Frame("lz4", pos, cur - pos, dict_id)


def frames(f, offset: int, end: int, magic: int) -> Iterator[Frame]:
    """The frames from ``offset`` while they are skippable frames or frames of ``magic``'s kind. The last one yielded
    has ``length`` None when the file ends inside it; the iteration stops at the first byte that is not a frame."""
    pos = offset
    walk = _zstd_frame if magic == ZSTD_MAGIC else _lz4_frame
    for _ in range(MAX_FRAMES):
        h = read_at(f, pos, 8)
        if len(h) < 4 or pos >= end:
            return
        m = struct.unpack_from("<I", h)[0]
        if SKIP_LO <= m <= SKIP_HI:
            if len(h) < 8:
                return
            ln = 8 + struct.unpack_from("<I", h, 4)[0]
            if pos + ln > end:
                return
            yield Frame("skip", pos, ln)
            pos += ln
        elif m == magic:
            fr = walk(f, pos, end)
            if fr is None:
                return
            yield fr
            if fr.length is None:
                return
            pos += fr.length
        else:
            return


def _first_real(f, offset: int, end: int, magic: int) -> Frame | None:
    for fr in frames(f, offset, end, magic):
        if fr.kind != "skip":
            return fr
    return None


class _FrameStream(Handler):
    """Common part of the two handlers."""

    magic = 0
    exts: tuple[str, ...] = ()
    uses_source_name = True
    priority = 60
    magics: list = []

    def _decoder(self, f, fr: Frame, ctx: ExtractContext) -> Iterator[bytes]:  # pragma: no cover - interface
        raise NotImplementedError

    def _ok_first(self, f, fr: Frame) -> bool:  # pragma: no cover - interface
        raise NotImplementedError

    def _frame_source(self, f, fr: Frame, ctx: ExtractContext, m, src) -> Iterator[bytes] | None:
        """The decoded output of one frame, or None when it needs a dictionary that is not available."""
        if fr.dict_id:
            return None
        return self._decoder(f, fr, ctx)

    def probe(self, f, offset, size):
        fr = _first_real(f, offset, size, self.magic)
        if fr is None or not self._ok_first(f, fr):
            return None
        return self.match(offset, None)

    def measure(self, f, offset, size):
        total = 0
        for fr in frames(f, offset, size, self.magic):
            if fr.length is None:
                return None
            total = fr.pos + fr.length - offset
        return total or None

    def extract(self, src, offset, length, ctx, m):
        state = {"end": offset, "frames": 0, "why": ""}
        end = os.path.getsize(src) if length is None else offset + length

        def gen(f):
            for fr in frames(f, offset, end, self.magic):
                if fr.kind == "skip":
                    state["end"] = fr.pos + fr.length
                    continue
                n = state["frames"] + 1
                src_iter = self._frame_source(f, fr, ctx, m, src)
                if src_iter is None:
                    state["why"] = f"frame {n} needs dictionary {fr.dict_id}, which the file does not hold"
                    return
                try:
                    yield from src_iter
                except Exception as e:  # noqa: BLE001 - the decoder's own errors: the frame is damaged
                    state["why"] = f"frame {n} damaged: {e}"
                    return
                if fr.length is None:
                    state["why"] = f"frame {n} is cut short"
                    return
                state["frames"] = n
                state["end"] = fr.pos + fr.length

        with open(src, "rb") as f:
            ctx.add_file(_out_name(m, self.exts), io.BufferedReader(GenReader(gen(f)), 1 << 20))
        if state["why"]:
            ctx.warn(f"{self.name} stream: {state['why']}")
        ctx.consumed = state["end"] - offset
        tail = end - state["end"]
        if tail > 0 and not state["why"]:
            ctx.warn(f"{tail} bytes after the last {self.name} frame are not a frame and were not decoded")


# A zstd block is up to 128 KiB (and the stream reader yields nothing before a whole block is in): PROBE_IN (64 KiB)
# rejected frames whose first block is larger, as in an initramfs compressed at a high level.
ZSTD_PROBE_IN = (1 << 17) + 128


class Zstd(_FrameStream):
    name = "zstd"
    magic = ZSTD_MAGIC
    exts = (".tzst", ".zst", ".zstd")
    magics = [(0, struct.pack("<I", ZSTD_MAGIC))] + [(0, struct.pack("<I", v)) for v in range(SKIP_LO, SKIP_HI + 1)]

    def _ok_first(self, f, fr):
        try:
            import zstandard
        except ImportError:
            return False
        if fr.dict_id:
            return fr.length is not None  # a complete frame that names a dictionary: reported, not decoded
        if fr.window > ZSTD_MAX_WINDOW:
            return False
        try:  # a stream reader yields what is asked for: a bounded probe whatever the frame claims
            out = zstandard.ZstdDecompressor(max_window_size=ZSTD_MAX_WINDOW).stream_reader(
                io.BytesIO(read_at(f, fr.pos, ZSTD_PROBE_IN))).read(PROBE_OUT)
        except Exception:  # noqa: BLE001
            return False
        return bool(out)

    # Files beside the input that may be the reference of a patch-from frame (the engine lists plain files only).
    sibling_pattern = staticmethod(lambda name: ".*")

    def _wants_reference(self, f, fr) -> bool:
        """A complete frame with no dictionary id whose blocks decode against a zero reference as long as its window
        (codecs/zstd_patch.py): a ``--patch-from`` frame, not a damaged one."""
        if fr.dict_id or fr.length is None or fr.length > ZSTD_PATCH_MAX_FRAME:
            return False
        return zstd_patch.needs_reference(lambda: io.BufferedReader(Window(f, fr.pos, fr.length), 1 << 18),
                                          fr.window, fr.checksum)

    def probe(self, f, offset, size):
        fr = _first_real(f, offset, size, self.magic)
        if fr is None:
            return None
        if self._ok_first(f, fr):
            return self.match(offset, None)
        if self._wants_reference(f, fr):
            return self.match(offset, None, needs_reference=True)
        if (not fr.dict_id and fr.checksum and fr.length is not None and fr.length <= ZSTD_PATCH_MAX_FRAME
                and fr.window <= ZSTD_MAX_WINDOW):  # may be a frame written with --no-dictID: extract looks for the dictionary
            return self.match(offset, None, needs_dictionary=True, dict_frame=fr.pos)
        return None

    def _dictionary_frame(self, f, fr, ctx, m, src) -> Iterator[bytes] | None:
        """A frame that names a dictionary id, or the first frame of a needs_dictionary match: decoded against the sibling
        file that satisfies it (cod15_zstddict), else None."""
        ready = m.info.pop("dict_ready", None)  # the first frame was already decoded by extract's check
        out = ctx.tempdir() / f"zdict-{fr.pos}.out"
        if ready is not None and ready[0] == fr.pos:
            out, got = ready[1], ready[2]
        else:
            names = [n for n in m.info.get("siblings", ()) if isinstance(n, str)]
            got = zstddict.resolve(f, fr, zstddict.beside(src, names, _by_similarity), out, ctx.budget.file_room()[0],
                                   ctx.check, ZSTD_MAX_WINDOW)
            if got is None:
                return None
        m.info.setdefault("dictionary_files", []).append(got)

        def gen() -> Iterator[bytes]:
            with open(out, "rb") as r:
                while True:
                    ctx.check()
                    b = r.read(OUT_STEP)
                    if not b:
                        break
                    yield b
            out.unlink(missing_ok=True)
        return gen()

    def _frame_source(self, f, fr, ctx, m, src):
        if fr.dict_id or (m.info.get("needs_dictionary") and fr.pos == m.info.get("dict_frame")):
            return self._dictionary_frame(f, fr, ctx, m, src)
        return super()._frame_source(f, fr, ctx, m, src)

    def extract(self, src, offset, length, ctx, m):
        if m.info.get("needs_dictionary"):
            end = os.path.getsize(src) if length is None else offset + length
            with open(src, "rb") as f:
                fr = _first_real(f, offset, end, self.magic)
                names = [n for n in m.info.get("siblings", ()) if isinstance(n, str)]
                if fr is None or fr.length is None:
                    raise NotThisFormat("no complete zstd frame")
                ready = ctx.tempdir() / "zdict-first.out"
                got = zstddict.resolve(f, fr, zstddict.beside(src, names, _by_similarity), ready, ctx.budget.file_room()[0],
                                       ctx.check, ZSTD_MAX_WINDOW)
                if got is None:
                    ctx.consumed = fr.pos + fr.length - offset
                    ctx.add_other("zstd-dictionary-frame", "zstd")
                    ctx.meta.update(zstd_window=fr.window, zstd_needs="dictionary", zstd_content_size=fr.content)
                    why = ("no file beside the input is its dictionary" if names
                           else "no file beside the input to use as a dictionary")
                    ctx.warn(f"zstd frame does not decode on its own and names no dictionary (a frame written with "
                             f"--no-dictID, or a damaged one; window {fr.window} bytes, content checksum): {why}")
                    if (tail := end - (fr.pos + fr.length)) > 0:
                        ctx.warn(f"{tail} bytes after the frame were not decoded")
                    return
                m.info["dict_ready"] = (fr.pos, ready, got)
        if not m.info.get("needs_reference"):
            super().extract(src, offset, length, ctx, m)
            if m.info.get("dictionary_files"):
                ctx.meta.update(zstd_dictionary=m.info["dictionary_files"][0])
            return
        end = os.path.getsize(src) if length is None else offset + length
        with open(src, "rb") as f:
            fr = _first_real(f, offset, end, self.magic)
            if fr is None or fr.length is None:
                raise NotThisFormat("no complete zstd frame")
            self._extract_patch(f, src, offset, fr, ctx, m)
        tail = end - (fr.pos + fr.length)
        if tail > 0:
            ctx.warn(f"{tail} bytes after the patch frame were not decoded")

    def _extract_patch(self, f, src, offset, fr, ctx, m):
        """A frame that needs reference data: opened against a file beside the input (the content checksum must
        agree), else named with the frame's facts and the reason."""
        ctx.consumed = fr.pos + fr.length - offset
        facts = (f"window {fr.window} bytes, " + (f"{fr.content} bytes of content, " if fr.content is not None else "")
                 + ("content checksum" if fr.checksum else "no content checksum"))
        if not fr.checksum:
            why = "no content checksum, so no candidate file can be proved to be the reference"
            names = []
        else:
            names = [n for n in m.info.get("siblings", ()) if isinstance(n, str)]
            why = "no file beside the input is its reference" if names else "no file beside the input to use as reference"
        for name in _by_similarity(names, os.path.basename(str(src)))[:ZSTD_PATCH_TRIES]:
            out = self._try_reference(f, fr, Path(src).parent / name, ctx)
            if out is not None:
                ctx.add_file(_out_name(m, self.exts), out)
                ctx.meta.update(zstd_patch_from=name, zstd_window=fr.window)
                return
        ctx.add_other("zstd-patch-frame", "zstd")
        ctx.meta.update(zstd_window=fr.window, zstd_needs="reference data", zstd_content_size=fr.content)
        ctx.warn(f"zstd frame needs reference data (zstd --patch-from; {facts}): {why}")

    @staticmethod
    def _try_reference(f, fr, ref: Path, ctx) -> Path | None:
        """The frame decoded against ``ref`` when its content checksum agrees, else None."""
        try:
            if ref.is_symlink() or not ref.is_file() or not 0 < ref.stat().st_size <= zstd_patch.MAX_WINDOW:
                return None
            data = ref.read_bytes()
        except OSError:
            return None
        out = ctx.tempdir() / "patch.out"
        limit = ctx.budget.file_room()[0]
        try:
            with open(out, "wb") as o:
                zstd_patch.decode_with_reference(
                    lambda: io.BufferedReader(Window(f, fr.pos, fr.length), 1 << 18), data,
                    max(fr.window, 1 << 10), o, ctx.check, limit)
        except CodecError:
            out.unlink(missing_ok=True)
            return None
        return out

    def _decoder(self, f, fr, ctx):
        import zstandard

        w = io.BufferedReader(Window(f, fr.pos, fr.length), 1 << 18)
        r = zstandard.ZstdDecompressor(max_window_size=ZSTD_MAX_WINDOW).stream_reader(w, read_across_frames=False)
        while True:
            ctx.check()
            b = r.read(OUT_STEP)
            if not b:
                return
            yield b


class Lz4Frame(_FrameStream):
    name = "lz4"
    magic = LZ4_MAGIC
    exts = (".lz4",)
    magics = [(0, struct.pack("<I", LZ4_MAGIC))] + [(0, struct.pack("<I", v)) for v in range(SKIP_LO, SKIP_HI + 1)]

    def _ok_first(self, f, fr):
        try:
            import lz4.frame
        except ImportError:
            return False
        if fr.dict_id:
            return fr.length is not None
        try:  # the descriptor's checksum already agreed; a first block that fits the probe must also decode
            d = lz4.frame.LZ4FrameDecompressor()
            d.decompress(read_at(f, fr.pos, min(fr.length or LZ4_PROBE, LZ4_PROBE)), PROBE_OUT)
        except Exception:  # noqa: BLE001
            return False
        return True

    def _decoder(self, f, fr, ctx):
        import lz4.frame

        w = io.BufferedReader(Window(f, fr.pos, fr.length), 1 << 18)
        r = lz4.frame.LZ4FrameFile(w, "rb")
        while True:
            ctx.check()
            b = r.read(OUT_STEP)
            if not b:
                return
            yield b


HANDLERS = [Zstd, Lz4Frame]
