"""Dalvik executable (DEX) class definitions.

Header (little endian): magic "dex\\n0NN\\0", ..., string_ids {size @56, offset @60}, type_ids {@64, @68},
class_defs {@96, @100}. A string_id is the offset of {uleb128 UTF-16 length, MUTF-8 bytes, NUL}; a type_id is
a string index; a class_def (32 bytes) starts with the type index of the class it defines. Only *defined*
classes are returned: types a file merely references (the Android framework) are not its content.
"""

from __future__ import annotations

import struct

MAGIC = b"dex\n"
MAX_CLASSES = 1 << 18


def _uleb(buf: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    for _ in range(5):
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, pos
        shift += 7
    raise ValueError("uleb128 too long")


def _string(buf: bytes, off: int) -> str:
    _n, pos = _uleb(buf, off)
    end = buf.index(b"\0", pos)
    # descriptors are ASCII in practice; MUTF-8 differs from UTF-8 only for NUL and supplementary chars
    return buf[pos:end].decode("utf-8", "replace")


MAX_STRINGS = 1 << 20


def strings(buf: bytes) -> list[str]:
    """Every string in the string pool (constants, names, descriptors); [] when not a DEX."""
    if len(buf) < 0x70 or buf[:4] != MAGIC or buf[7] != 0:
        return []
    try:
        n_str, o_str = struct.unpack_from("<2I", buf, 56)
        if n_str > MAX_STRINGS or o_str + 4 * n_str > len(buf):
            return []
        out = []
        for off in struct.unpack_from(f"<{n_str}I", buf, o_str):
            if off < len(buf):
                out.append(_string(buf, off))
        return out
    except (ValueError, IndexError, struct.error):
        return []


def defined_classes(buf: bytes) -> list[str]:
    """Descriptors of the classes the file defines ("Lokhttp3/OkHttpClient;"); [] when not a DEX."""
    if len(buf) < 0x70 or buf[:4] != MAGIC or buf[7] != 0:
        return []
    try:
        n_str, o_str, n_typ, o_typ = struct.unpack_from("<4I", buf, 56)
        n_cls, o_cls = struct.unpack_from("<2I", buf, 96)
        if n_cls > MAX_CLASSES or o_cls + 32 * n_cls > len(buf) or o_typ + 4 * n_typ > len(buf) \
                or o_str + 4 * n_str > len(buf):
            return []
        out: list[str] = []
        for i in range(n_cls):
            t = struct.unpack_from("<I", buf, o_cls + 32 * i)[0]
            if t >= n_typ:
                continue
            s = struct.unpack_from("<I", buf, o_typ + 4 * t)[0]
            if s >= n_str:
                continue
            off = struct.unpack_from("<I", buf, o_str + 4 * s)[0]
            if off >= len(buf):
                continue
            out.append(_string(buf, off))
        return out
    except (ValueError, IndexError, struct.error):
        return []
