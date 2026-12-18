"""Zstandard frames that need reference data (``zstd --patch-from=FILE``): classify them and decode them against a file.

A patch-from frame is an ordinary RFC 8878 frame (https://datatracker.ietf.org/doc/html/rfc8878) whose sequences point
back into a *reference* the decoder is given out of band (the CLI loads it as a prefix, ``ZSTD_CCtx_refPrefix``). It
names no dictionary id, so nothing in the frame says it needs one; the one signal is that its blocks fail to decode
alone. Here that is told from a damaged frame in two steps, neither of which guesses:

* :func:`needs_reference`: the frame's block structure is already known complete (the caller walked it); decoded against a
  *placeholder* reference of zero bytes (as long as the frame's window), a frame that wanted a reference runs through
  every block (sequence offsets only index the history, never its values) and ends at most in a content-checksum
  mismatch; a damaged frame fails in a block (bad Huffman or FSE table, literal or sequence section) whatever the history.
* :func:`decode_with_reference`: the frame decoded against a candidate file. The frame's content checksum (XXH64 of the
  output) is the only proof the file is the reference, so a frame without a checksum is never decoded against a guess.
"""

from __future__ import annotations

import functools
from typing import BinaryIO, Callable

from . import CodecError

MAX_WINDOW = 1 << 27  # zstd's default decoder limit (128 MiB): a larger window is neither probed nor decoded
CHECK_OUT = 8 << 20  # output decoded while classifying (a frame that is fine this far is taken as wanting a reference)
STEP = 1 << 18


def _decompressor(dict_bytes: bytes, window: int):
    import zstandard

    d = zstandard.ZstdCompressionDict(dict_bytes, dict_type=zstandard.DICT_TYPE_RAWCONTENT)
    return zstandard.ZstdDecompressor(dict_data=d, max_window_size=max(window, 1 << 10))


@functools.lru_cache(maxsize=1)
def _zero_reference(window: int):
    """The placeholder reference of ``window`` zero bytes, built once: a file of many copies of one patch frame is
    carved at every copy, and a 128 MiB window cost 0.1 s per probe (a 100 KB file of 200 copies took 5 minutes).
    One entry only, so a process holds at most one such buffer (twice the window)."""
    import zstandard

    return zstandard.ZstdCompressionDict(bytes(window), dict_type=zstandard.DICT_TYPE_RAWCONTENT)


def needs_reference(open_frame: Callable[[], BinaryIO], window: int, checksum: bool) -> bool:
    """True when the frame decodes block by block against a zero reference of ``window`` bytes (up to MAX_WINDOW) and
    its only complaint, if any, is the content checksum. ``open_frame`` returns a fresh reader on the frame's bytes."""
    if not 0 < window <= MAX_WINDOW:
        return False
    try:
        import zstandard
    except ImportError:
        return False
    reader = zstandard.ZstdDecompressor(dict_data=_zero_reference(window), max_window_size=max(window, 1 << 10)
                                        ).stream_reader(open_frame(), read_across_frames=False)
    got = 0
    try:
        while got < CHECK_OUT:
            b = reader.read(STEP)
            if not b:
                return True  # decoded to the end: no block error, and a checksum cannot match zeros by chance
            got += len(b)
        return True
    except zstandard.ZstdError as e:
        return "checksum" in str(e).lower()
    except Exception:  # noqa: BLE001
        return False
    finally:
        reader.close()


def decode_with_reference(open_frame: Callable[[], BinaryIO], reference: bytes, window: int, out: BinaryIO,
                          check: Callable[[], None], limit: int) -> int:
    """Decode the frame against ``reference`` into ``out``; the content checksum must agree (raises CodecError).
    ``check`` is called between steps; ``limit`` caps the output. Returns the output size."""
    import zstandard

    reader = _decompressor(reference, max(window, len(reference))).stream_reader(open_frame(), read_across_frames=False)
    total = 0
    try:
        while True:
            check()
            b = reader.read(STEP)
            if not b:
                break
            total += len(b)
            if total > limit:
                raise CodecError("output over the limit")
            out.write(b)
    except zstandard.ZstdError as e:
        raise CodecError(str(e)) from e
    finally:
        reader.close()
    return total
