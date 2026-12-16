"""Small pure-Python decompressors for the codecs microcontroller and RTOS images use.

Every module offers ``decompress(data: bytes, max_out: int, ...) -> bytes``. A decoder raises ``CodecError`` (a
``ValueError``) on input that is not valid for it, and ``OutputLimit`` (a ``CodecError``) when the output would pass
``max_out``; it never returns more than ``max_out`` bytes. None of these codecs has a checksum of its own, so a
decoder's output proves nothing: callers accept it only when something outside the codec agrees (an exact length
stated by the container, a checksum, or a validated inner format).

Which formats call which codec is listed in ``docs/lanes/mcu.md``.
"""

from __future__ import annotations


class CodecError(ValueError):
    """The input is not valid data for this codec."""


class OutputLimit(CodecError):
    """The decoded data would exceed the caller's ``max_out``."""


def copy_match(out: bytearray, distance: int, length: int, max_out: int) -> None:
    """Append ``length`` bytes copied from ``distance`` bytes back (the source may overlap the bytes being written)."""
    n = len(out)
    if distance <= 0 or distance > n:
        raise CodecError(f"match distance {distance} is outside the {n} bytes decoded so far")
    if n + length > max_out:
        raise OutputLimit(f"output would pass {max_out} bytes")
    if distance >= length:
        out += out[n - distance:n - distance + length]
        return
    chunk = bytes(out[n - distance:])
    reps, rem = divmod(length, distance)
    out += chunk * reps + chunk[:rem]
