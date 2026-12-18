"""ext4 inline-data directories (feature ``inline_data``): helper for the ext reader in ``fs_a.py``.

A directory whose inode has ``EXT4_INLINE_DATA_FL`` keeps its entries inside the inode instead of in a block: the first
four bytes of ``i_block`` are the parent's inode number, the next 56 bytes are directory entries (ordinary
``ext4_dir_entry_2`` records, the last one's ``rec_len`` runs to the end of ``i_block``), and, when the directory
outgrows that, the rest of the entries are the value of the in-inode extended attribute ``system.data``
(``name_index`` 7, name ``data``), again as plain entries without ``.`` and ``..``.

Layout (kernel documentation, "ext4 Data Structures and Algorithms", sections "Inline Data" and "Extended Attributes"
at https://docs.kernel.org/filesystems/ext4/; in-inode attributes start at ``128 + i_extra_isize`` with the magic
0xEA020000, entries are 16 bytes plus the padded name and values are addressed from the first entry).
"""

from __future__ import annotations

import struct

I_BLOCK = 40
I_BLOCK_LEN = 60
XATTR_MAGIC = 0xEA020000
INLINE_DATA_FL = 0x10000000
MAX_PAD = 1 << 24  # an inline file claiming more than this is damage, not a sparse tail


class InlineError(Exception):
    pass


def system_data(inode: bytes) -> bytes:
    """The value of the in-inode ``system.data`` attribute (b"" when the inode has none)."""
    if len(inode) <= 128 + 4:
        return b""
    extra = struct.unpack_from("<H", inode, 128)[0]
    start = 128 + extra
    if extra < 4 or extra % 4 or start + 4 > len(inode):
        return b""
    if struct.unpack_from("<I", inode, start)[0] != XATTR_MAGIC:
        return b""
    first = start + 4
    pos = first
    while pos + 16 <= len(inode):
        name_len, index, voff, vblock, vsize, _hash = struct.unpack_from("<BBHIII", inode, pos)
        if name_len == 0 and index == 0 and voff == 0 and vblock == 0:
            break  # the all-zero terminating entry
        name = inode[pos + 16: pos + 16 + name_len]
        if index == 7 and name == b"data":
            if vblock != 0:
                raise InlineError("system.data lives in an EA inode")
            if vsize == 0:
                return b""
            if first + voff + vsize > len(inode):
                raise InlineError("system.data value runs past the inode")
            return inode[first + voff: first + voff + vsize]
        pos += (16 + name_len + 3) & ~3
    return b""


def file_data(inode: bytes) -> tuple[bytes, bool]:
    """The content of an inline-data regular file or symlink: ``i_block`` (60 bytes) then ``system.data``.

    Returns (data, padded). A file whose size is larger than what the inode holds is a sparse tail as ``mke2fs -d`` writes
    for an all-zero source (flag set, nothing stored): it reads as zeros and ``padded`` says so."""
    if len(inode) < I_BLOCK + I_BLOCK_LEN:
        raise InlineError("inode too short")
    size = struct.unpack_from("<I", inode, 4)[0]
    if (struct.unpack_from("<H", inode, 0)[0] & 0xF000) == 0x8000:
        size |= struct.unpack_from("<I", inode, 108)[0] << 32
    if size > MAX_PAD:
        raise InlineError(f"inline file claims {size} bytes")
    data = inode[I_BLOCK: I_BLOCK + I_BLOCK_LEN]
    if size > I_BLOCK_LEN:
        data += system_data(inode)
    if len(data) < size:
        return data + bytes(size - len(data)), True
    return data[:size], False


def _entries(buf: bytes, base: int, out: list[tuple[bytes, int]]) -> None:
    pos = base
    n = len(buf)
    while pos + 8 <= n:
        child, rec_len, name_len = struct.unpack_from("<IHB", buf, pos)
        if rec_len < 8 or rec_len % 4 or pos + rec_len > n or name_len > rec_len - 8:
            raise InlineError("inline directory entry is damaged")
        if child and name_len:
            out.append((buf[pos + 8: pos + 8 + name_len], child))
        pos += rec_len


def dir_entries(inode: bytes) -> list[tuple[bytes, int]]:
    """The (name, inode number) pairs of an inline-data directory, without ``.`` and ``..``."""
    if len(inode) < I_BLOCK + I_BLOCK_LEN:
        raise InlineError("inode too short")
    size = struct.unpack_from("<I", inode, 4)[0]
    iblock = inode[I_BLOCK: I_BLOCK + I_BLOCK_LEN]
    out: list[tuple[bytes, int]] = []
    _entries(iblock, 4, out)
    if size > I_BLOCK_LEN:
        extra = system_data(inode)
        if len(extra) != size - I_BLOCK_LEN:
            raise InlineError(f"inline directory of {size} bytes holds {I_BLOCK_LEN + len(extra)}")
        _entries(extra, 0, out)
    return [(n, c) for n, c in out if n not in (b".", b"..")]
