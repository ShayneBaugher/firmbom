"""Dalvik executable (DEX) class definitions.

Header (little endian): magic "dex\\n0NN\\0", ..., string_ids {size @56, offset @60}, type_ids {@64, @68},
class_defs {@96, @100}. A string_id is the offset of {uleb128 UTF-16 length, MUTF-8 bytes, NUL}; a type_id is
a string index; a class_def (32 bytes) starts with the type index of the class it defines. Only *defined*
classes are returned: types a file merely references (the Android framework) are not its content.
"""

from __future__ import annotations

import struct

MAGIC = b"dex\n"
CMAGIC = b"cdex"
HEADER = 0x70
CHEADER = 0x88
ENDIAN = 0x12345678
MAX_CLASSES = 1 << 18
MAX_TYPES = 1 << 20
MAX_DATA = 256 << 20


def is_compact(buf: bytes) -> bool:
    return len(buf) >= HEADER and buf[:4] == CMAGIC and buf[7] == 0 and buf[4:7].isdigit()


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


def _layout(buf: bytes):
    """(n_str, o_str, n_typ, o_typ, n_cls, o_cls, data_base) of a plain or compact dex, or None.

    ``data_base`` is what string data offsets add to: 0 for a plain dex, ``data_off`` for a compact one (whose
    data section must then lie inside ``buf``)."""
    if len(buf) < HEADER or buf[7] != 0:
        return None
    if buf[:4] == MAGIC:
        base = 0
    elif is_compact(buf):
        base = struct.unpack_from("<I", buf, 108)[0]
        if base >= len(buf):
            return None
    else:
        return None
    n_str, o_str, n_typ, o_typ = struct.unpack_from("<4I", buf, 56)
    n_cls, o_cls = struct.unpack_from("<2I", buf, 96)
    if n_str > MAX_STRINGS or o_str + 4 * n_str > len(buf):
        return None
    return n_str, o_str, n_typ, o_typ, n_cls, o_cls, base


def strings(buf: bytes) -> list[str]:
    """Every string in the string pool (constants, names, descriptors); [] when not a DEX."""
    lay = _layout(buf)
    if lay is None:
        return []
    n_str, o_str, _nt, _ot, _nc, _oc, base = lay
    try:
        out = []
        for off in struct.unpack_from(f"<{n_str}I", buf, o_str):
            if base + off < len(buf):
                out.append(_string(buf, base + off))
        return out
    except (ValueError, IndexError, struct.error):
        return []


def defined_classes(buf: bytes) -> list[str]:
    """Descriptors of the classes the file defines ("Lokhttp3/OkHttpClient;"); [] when not a DEX."""
    lay = _layout(buf)
    if lay is None:
        return []
    n_str, o_str, n_typ, o_typ, n_cls, o_cls, base = lay
    if n_cls > MAX_CLASSES or n_typ > MAX_TYPES or o_cls + 32 * n_cls > len(buf) or o_typ + 4 * n_typ > len(buf):
        return []
    try:
        out: list[str] = []
        for i in range(n_cls):
            t = struct.unpack_from("<I", buf, o_cls + 32 * i)[0]
            if t >= n_typ:
                continue
            s = struct.unpack_from("<I", buf, o_typ + 4 * t)[0]
            if s >= n_str:
                continue
            off = base + struct.unpack_from("<I", buf, o_str + 4 * s)[0]
            if off >= len(buf):
                continue
            out.append(_string(buf, off))
        return out
    except (ValueError, IndexError, struct.error):
        return []


def compact_header(buf: bytes) -> dict | None:
    """The fields of a compact dex header that locate its tables and data section, or None."""
    if len(buf) < HEADER or not is_compact(buf):
        return None
    file_size, header_size, endian = struct.unpack_from("<III", buf, 32)
    if endian != ENDIAN or header_size < HEADER:
        return None
    return {"file_size": file_size, "header_size": header_size,
            "data_size": struct.unpack_from("<I", buf, 104)[0], "data_off": struct.unpack_from("<I", buf, 108)[0]}


def compact_to_plain(buf: bytes, data: bytes) -> bytes | None:
    """A plain dex holding the string pool, type ids and class_defs (class index only) of the compact dex ``buf``;
    ``data`` is its data section (the bytes at ``data_off`` that string data offsets are relative to).
    None when the tables do not fit ``buf`` or ``data`` (a truncated or hostile file)."""
    hdr = compact_header(buf)
    if hdr is None:
        return None
    n_str, o_str, n_typ, o_typ = struct.unpack_from("<4I", buf, 56)
    n_cls, o_cls = struct.unpack_from("<2I", buf, 96)
    if n_cls > MAX_CLASSES or n_str > MAX_STRINGS or n_typ > MAX_TYPES:
        return None
    if o_cls + 32 * n_cls > len(buf) or o_typ + 4 * n_typ > len(buf) or o_str + 4 * n_str > len(buf):
        return None
    str_off = struct.unpack_from(f"<{n_str}I", buf, o_str)
    types = buf[o_typ:o_typ + 4 * n_typ]
    classes = bytearray(32 * n_cls)
    for i in range(n_cls):
        classes[32 * i:32 * i + 4] = buf[o_cls + 32 * i:o_cls + 32 * i + 4]
    pool = bytearray()
    new_off: list[int] = []
    o_new_str = HEADER
    o_new_typ = o_new_str + 4 * n_str
    o_new_cls = o_new_typ + 4 * n_typ
    o_new_data = o_new_cls + 32 * n_cls
    for off in str_off:
        new_off.append(o_new_data + len(pool))
        try:
            _n, pos = _uleb(data, off)
            end = data.index(b"\0", pos)
        except (ValueError, IndexError):
            pool += b"\x00\x00"  # an empty string where the data is missing
            continue
        pool += data[off:end + 1]
    out = bytearray(HEADER)
    out[0:8] = b"dex\n035\0"
    struct.pack_into("<IIIII", out, 32, o_new_data + len(pool), HEADER, ENDIAN, 0, 0)
    struct.pack_into("<I", out, 52, 0)  # no map list
    struct.pack_into("<4I", out, 56, n_str, o_new_str, n_typ, o_new_typ)
    struct.pack_into("<2I", out, 96, n_cls, o_new_cls)
    struct.pack_into("<2I", out, 104, len(pool), o_new_data)
    out += struct.pack(f"<{n_str}I", *new_off) + types + classes + pool
    import zlib
    struct.pack_into("<I", out, 8, zlib.adler32(bytes(out[12:])) & 0xFFFFFFFF)
    return bytes(out)
